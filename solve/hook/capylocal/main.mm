/* Tweak.x — CapyLocal v0.2
 *
 * 进程内假服务端。不需要外部 fake_server、不需要 hosts、不需要系统代理、不需要装 CA。
 *
 * ── 为什么不能像普通 App 那样 hook NSURLSession / NSURLProtocol ──
 * CapyPlayer 是 Flutter。网络走 dart:io → BoringSSL + BSD socket，
 * 完全不经过 NSURLSession / NSURLProtocol（已核对：App.framework 里这两个符号 0 命中）。
 * 所以能在进程里拦的只有两头：
 *   (a) 名字解析 / 建连：getaddrinfo + connect
 *   (b) 自己在进程里当 TLS 服务端，把 JSON 直接写进这条连接
 *
 * ── 做法 ──
 *   getaddrinfo("api-capyplayer.feifeiduck.cn") -> 127.0.0.1
 *   connect(127.0.0.1:443)                      -> 127.0.0.1:8443
 *   本进程在 8443 跑 SecureTransport 服务端，证书是内嵌 p12
 *   Security trust 求值恒真（不依赖 App 里那个 Ignore certificate errors 开关）
 *   只 mock 订阅链路，其余请求在进程内当 TLS 客户端转发到真站（登录/追剧/TMDB 照常）
 */

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <CommonCrypto/CommonDigest.h>
#import <dispatch/dispatch.h>
#import <Security/Security.h>
#import <Security/SecureTransport.h>
#import <sys/socket.h>
#import <sys/time.h>
#import <netinet/in.h>
#import <netinet/tcp.h>
#import <arpa/inet.h>
#import <netdb.h>
#import <pthread.h>
#import <dlfcn.h>
#import <unistd.h>
#import <errno.h>
#import <os/log.h>

#import "rebind.h"
#import "cert_blob.h"
#import "mock_tables.h"

#define LOCAL_PORT      8443
#define UPSTREAM_HOST   "api-capyplayer.feifeiduck.cn"
#define UPSTREAM_PORT   443
#define IO_TIMEOUT_SEC  12

static os_log_t gLog;

/* ── 日志 ──
 *
 * 三级开关（Makefile 里 -DCAPY_LOG=N 控制）：
 *
 *   0 = 全关。完全不写文件，不产生任何 IO。
 *
 *   1 = 只写启动诊断（**默认**）。
 *       每次启动写 6~8 行：重绑结果、证书状态、监听状态。
 *       单个会话固定几百字节，不会随使用时间增长。
 *       平时出问题能拿这个定位"有没有挂上"。
 *
 *   2 = 全开，含每次请求。
 *       每个请求 3 行（accept / 路径 / 结果），排查订阅逻辑时用。
 *       长时间挂后台会持续增长 —— 只在需要时临时打开。
 *
 * 路径：我的 iPhone → CapyPlayer → CapyLocal.log
 * （Info.plist 里 UIFileSharingEnabled=true，文件 App 可见）
 *
 * 每次启动会清空重写，所以不会有跨会话累积。
 */
#ifndef CAPY_LOG
#define CAPY_LOG 1
#endif

static NSString *gLogPath = nil;
static pthread_mutex_t gLogMtx = PTHREAD_MUTEX_INITIALIZER;

static void CapyLogOpen(void) {
#if CAPY_LOG > 0
    @autoreleasepool {
        NSString *docs = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents"];
        [[NSFileManager defaultManager] createDirectoryAtPath:docs
                                  withIntermediateDirectories:YES
                                                   attributes:nil
                                                        error:NULL];
        gLogPath = [docs stringByAppendingPathComponent:@"CapyLocal.log"];
        [[NSFileManager defaultManager] removeItemAtPath:gLogPath error:NULL];
        NSString *hdr = [NSString stringWithFormat:
            @"=== CapyLocal %@ pid=%d ===\n", [NSDate date], getpid()];
        [hdr writeToFile:gLogPath atomically:NO
                encoding:NSUTF8StringEncoding error:NULL];
    }
#endif
}

/// 无条件写（错误/启动诊断），受 CAPY_LOG >= 1 控制
static void CL(NSString *fmt, ...) {
#if CAPY_LOG > 0
    va_list ap; va_start(ap, fmt);
    NSString *s = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);

    NSLog(@"[CapyLocal] %@", s);

    if (!gLogPath) return;
    pthread_mutex_lock(&gLogMtx);
    @try {
        NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:gLogPath];
        if (fh) {
            [fh seekToEndOfFile];
            [fh writeData:[[s stringByAppendingString:@"\n"]
                dataUsingEncoding:NSUTF8StringEncoding]];
            [fh closeFile];
        }
    } @catch (NSException *e) {
        // 日志失败不能影响业务
    }
    pthread_mutex_unlock(&gLogMtx);
#else
    (void)fmt;
#endif
}

/// 只写请求级日志，受 CAPY_LOG >= 2 控制（生产环境完全不写）
static void CLV(NSString *fmt, ...) {
#if CAPY_LOG >= 2
    va_list ap; va_start(ap, fmt);
    NSString *s = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);

    if (!gLogPath) return;
    pthread_mutex_lock(&gLogMtx);
    @try {
        NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:gLogPath];
        if (fh) {
            [fh seekToEndOfFile];
            [fh writeData:[[s stringByAppendingString:@"\n"]
                dataUsingEncoding:NSUTF8StringEncoding]];
            [fh closeFile];
        }
    } @catch (NSException *e) {}
    pthread_mutex_unlock(&gLogMtx);
#else
    (void)fmt;
#endif
}

#pragma mark - 证书

static SecIdentityRef gIdentity = NULL;

static BOOL LoadIdentity(void) {
    static pthread_mutex_t mtx = PTHREAD_MUTEX_INITIALIZER;
    pthread_mutex_lock(&mtx);

    if (gIdentity) { pthread_mutex_unlock(&mtx); return YES; }

    NSData *p12 = [[NSData alloc] initWithBase64EncodedString:@(kCapyP12B64)
                                                     options:NSDataBase64DecodingIgnoreUnknownCharacters];
    if (!p12.length) {
        CL(@"p12 base64 解码失败");
        pthread_mutex_unlock(&mtx);
        return NO;
    }

    NSDictionary *opts = @{ (__bridge id)kSecImportExportPassphrase : @(kCapyP12Passphrase) };
    CFArrayRef items = NULL;
    OSStatus st = SecPKCS12Import((__bridge CFDataRef)p12, (__bridge CFDictionaryRef)opts, &items);
    if (st != errSecSuccess || !items || CFArrayGetCount(items) == 0) {
        CL(@"SecPKCS12Import 失败: %d", (int)st);
        if (items) CFRelease(items);
        pthread_mutex_unlock(&mtx);
        return NO;
    }
    NSDictionary *first = (__bridge NSDictionary *)CFArrayGetValueAtIndex(items, 0);
    SecIdentityRef ident = (__bridge_retained SecIdentityRef)first[(__bridge id)kSecImportItemIdentity];
    CFRelease(items);
    if (!ident) {
        CL(@"p12 里没有 identity");
        pthread_mutex_unlock(&mtx);
        return NO;
    }
    gIdentity = ident;
    CL(@"证书就绪");
    pthread_mutex_unlock(&mtx);
    return YES;
}

#pragma mark - mock 响应

static NSString *FarFutureISO(void) {
    static NSString *v; static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSDateFormatter *f = [[NSDateFormatter alloc] init];
        f.dateFormat = @"yyyy-MM-dd'T'HH:mm:ss'Z'";
        f.timeZone = [NSTimeZone timeZoneWithAbbreviation:@"UTC"];
        f.locale = [NSLocale localeWithLocaleIdentifier:@"en_US_POSIX"];
        v = [f stringFromDate:[NSDate dateWithTimeIntervalSinceNow:86400.0 * 3650]];
    });
    return v;
}

// ── 真实取值（来源：2026-12-02 HAR 实测） ──
// 未订阅：{"code":1000,"data":{"has_subscription":false,"is_active":false}}   57 字节
// 已订阅：{"code":1000,"data":{"has_subscription":true,"is_active":true,
//          "subscription":{plan_id:"pro_lifetime", plan:{name,type:"permanent",...}, ...}}}
//
// 关键：subscription 对象是必需的。只给扁平布尔会导致 UI 静默失败。
static NSString *const kPlanID = @"pro_lifetime";
static NSString *const kPlanName = @"Pro Subscription - lifetime";

static NSDictionary *BuildPlan(void) {
    return @{
        @"id": @"8b9253c6-4073-45a5-94fb-ffe549302fb3",
        @"created_at": @"2025-12-29T03:16:45.036972Z",
        @"updated_at": @"2025-12-29T03:16:45.036972Z",
        @"plan_id": kPlanID,
        @"name": kPlanName,
        @"type": @"permanent",
        @"duration": @0,
        @"price": @58,
        @"currency": @"CNY",
        @"is_active": @YES,
        @"description": @"",
        @"apple_product_id": kPlanID,
        @"google_product_id": kPlanID,
    };
}

static NSDictionary *BuildSubscription(void) {
    return @{
        @"id": @"a4f71165-8588-4f24-a8c3-b6a5fcf8af33",
        @"created_at": @"2026-04-14T14:13:28.628819Z",
        @"updated_at": @"2026-04-14T14:13:28.628819Z",
        @"user_id": @"9d9ea64b-f7bd-49c6-9149-8849c92b9108",
        @"user": @{
            @"id": @"", @"created_at": @"0001-01-01T00:00:00Z",
            @"updated_at": @"0001-01-01T00:00:00Z",
            @"username": @"", @"email": @"", @"avatar": @"",
            @"is_active": @NO, @"provider": @"",
        },
        @"plan_id": kPlanID,
        @"plan": BuildPlan(),
        @"status": @"active",
        @"source": @"redeem_code",
        @"start_time": @"2026-04-14T14:13:28.628235Z",
        @"end_time": [NSNull null],
        @"auto_renew": @NO,
        @"next_renewal_time": [NSNull null],
        @"cancel_time": [NSNull null],
        @"redeem_code_id": @"5276c406-fe30-465c-9ca9-ea6aa683676c",
        @"purchase_receipt_id": [NSNull null],
    };
}

static NSDictionary *SubData(void) {
    NSString *exp = FarFutureISO();
    NSMutableDictionary *d = [@{
        /* 布尔：命名变体全给一份，客户端命中哪个都过 */
        @"has_subscription": @YES,        @"hasSubscription": @YES,
        @"has_active_subscription": @YES, @"hasActiveSubscription": @YES,
        @"is_active": @YES,               @"isActive": @YES,
        @"active": @YES,                  @"subscribed": @YES,
        @"is_subscribed": @YES,           @"isSubscribed": @YES,
        @"verified": @YES,                @"purchase_verified": @YES,
        @"is_pro": @YES,                  @"isPro": @YES,
        @"pro": @YES,                     @"premium": @YES,
        @"entitled": @YES,                @"sandboxEntitlement": @YES,
        @"skipIntroOutro": @YES,
        @"freeTrial": @NO,                @"auto_renew": @YES, @"autoRenew": @YES,
        /* 计划 */
        @"current_plan": kPlanID,         @"currentPlan": kPlanID,
        @"plan": kPlanID,                 @"plan_id": kPlanID,
        @"product_id": kPlanID,
        @"apple_product_id": kPlanID,
        @"subscription_type": @"permanent", @"status": @"active",
        @"source": @"redeem_code",
        /* 时间 */
        @"expires_at": exp, @"expiresAt": exp, @"expires": exp,
        @"next_renewal_time": exp, @"nextRenewalTime": exp,
        @"expires_in": @(86400 * 3650),
        @"purchase_date": @"2026-01-01T00:00:00Z",
        /* 交易 / 环境 */
        @"original_transaction_id": @"2000000999999999",
        @"transaction_id": @"2000000999999999",
        @"environment": @"Production", @"store_environment": @"Production",
        @"is_sandbox": @NO,
        @"auto_renew_status": @1,
    } mutableCopy];

    /* ★ 必需：真实已订阅响应里一定有这个嵌套对象 */
    d[@"subscription"] = BuildSubscription();

    return d;
}

static NSDictionary *Envelope(NSDictionary *data) {
    /* 真站外壳：{"code":1000,"message":"success","data":{...}}（客户端解析器叫 ApiResponse） */
    return @{ @"code": @1000, @"message": @"success", @"data": data };
}

/// 返回 nil = 不认识，走透传
static NSDictionary *MockBodyForPath(NSString *path) {
    if (!path.length) path = @"/";

    if ([path containsString:@"/subscriptions/status"]) {
        NSMutableDictionary *d = [SubData() mutableCopy];
        d[@"available_plans"] = @[ @{
            @"plan_id": kPlanID,
            @"product_id": kPlanID,
            @"name": kPlanName,
            @"type": @"permanent",
            @"duration": @0,
            @"price": @58, @"currency": @"CNY",
            @"period": @"lifetime", @"is_current": @YES,
        } ];
        return Envelope(d);
    }
    if ([path containsString:@"/subscriptions/verify/ios"] ||
        [path containsString:@"/subscriptions/sync/ios"]) {
        NSMutableDictionary *d = [SubData() mutableCopy];
        d[@"success"] = @YES;
        d[@"valid"] = @YES;
        d[@"synced"] = @YES;
        d[@"sync_state"] = @"synced";
        return Envelope(d);
    }
    if ([path containsString:@"/user/account"]) {
        NSMutableDictionary *d = [SubData() mutableCopy];
        d[@"id"] = @"9d9ea64b-f7bd-49c6-9149-8849c92b9108";
        d[@"email"] = @"fixture@local.test";
        d[@"device_limit"] = @99;
        d[@"entitlements"] = @{ @"pro": @YES,
                                @"subtitle_search": @YES,
                                @"skip_intro_outro": @YES };
        return Envelope(d);
    }
    if ([path isEqualToString:@"/health"] || [path hasSuffix:@"/health"]) {
        return @{ @"code": @1000, @"message": @"success",
                  @"data": @{ @"status": @"healthy", @"service": @"capyplayer-api" } };
    }
    return nil;
}

#pragma mark - 原始实现

static int (*orig_connect)(int, const struct sockaddr *, socklen_t);
static int (*orig_getaddrinfo)(const char *, const char *, const struct addrinfo *, struct addrinfo **);
static OSStatus (*orig_SecTrustGetTrustResult)(SecTrustRef, SecTrustResultType *);
static Boolean (*orig_SecTrustEvaluateWithError)(SecTrustRef, CFErrorRef *);
static OSStatus (*orig_SecTrustEvaluate)(SecTrustRef, SecTrustResultType *);

static BOOL IsLoopback(const struct sockaddr_in *in) {
    return (ntohl(in->sin_addr.s_addr) >> 24) == 127;
}

/* 监听就绪标志。
 *
 * 关键：重绑在构造器里立刻做，但服务端是后台才起。
 * 如果在这两者之间（几十毫秒窗口）App 发起请求，
 * getaddrinfo 会把域名指向 127.0.0.1 而没人监听 → 连接被拒。
 *
 * 所以两个 hook 都要先看这个标志：
 *   gServerReady == 0  →  完全走原逻辑，不重定向
 *   gServerReady == 1  →  才重定向
 */
static volatile int gServerReady = 0;

static int my_connect(int fd, const struct sockaddr *addr, socklen_t len) {
    if (gServerReady && addr && addr->sa_family == AF_INET &&
        len >= (socklen_t)sizeof(struct sockaddr_in)) {
        struct sockaddr_in in;
        memcpy(&in, addr, sizeof(in));
        /* 只重写"发往 127.0.0.1:443"的连接（域名已被下面的 getaddrinfo 改成回环） */
        if (IsLoopback(&in) && ntohs(in.sin_port) == 443) {
            in.sin_port = htons(LOCAL_PORT);
            return orig_connect(fd, (struct sockaddr *)&in, sizeof(in));
        }
    }
    if (!orig_connect) { errno = ECONNREFUSED; return -1; }
    return orig_connect(fd, addr, len);
}

static int my_getaddrinfo(const char *node, const char *service,
                          const struct addrinfo *hints, struct addrinfo **res) {
    if (!orig_getaddrinfo) return EAI_FAIL;
    if (gServerReady && node && strcasecmp(node, UPSTREAM_HOST) == 0) {
        CL(@"getaddrinfo %s -> 127.0.0.1", node);
        return orig_getaddrinfo("127.0.0.1", service, hints, res);
    }
    return orig_getaddrinfo(node, service, hints, res);
}

/* ── trust 求值：只放行我们自己的证书 ──
 *
 * 之前是"无条件恒真"，那等于给全系统所有 HTTPS 开后门 ——
 * 银行、支付、任何 App 的 TLS 校验都变成了摆设。太粗暴，也不安全。
 *
 * 现在改成白名单：
 *   1) 取信任链里的叶子证书，算 DER 的 sha256
 *   2) 等于我们内嵌的那张（kCapyCertSHA256）才返回"通过"
 *   3) 其它一律交还原函数，按系统原有逻辑判定
 *
 * 这样只有 api-capyplayer.feifeiduck.cn 走了我们的自签证书时才会被放行，
 * 其它任何域名的证书校验完全不受影响。
 *
 * 内嵌证书指纹（DER sha256）：
 *   c747b5b605b32ea39bdb9b0ce73bd3efb18d1a05a407bbf1c82d80bb76672fb1
 */
#define kCapyCertSHA256 "c747b5b605b32ea39bdb9b0ce73bd3efb18d1a05a407bbf1c82d80bb76672fb1"

/// 判断这个 trust 的叶子证书是不是我们内嵌的那张
static BOOL CapyTrustIsOurs(SecTrustRef trust) {
    if (!trust) return NO;

    CFIndex count = SecTrustGetCertificateCount(trust);
    if (count <= 0) return NO;

    // 叶子证书是 index 0
    SecCertificateRef leaf = SecTrustGetCertificateAtIndex(trust, 0);
    if (!leaf) return NO;

    CFDataRef der = SecCertificateCopyData(leaf);
    if (!der) return NO;

    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(CFDataGetBytePtr(der), (CC_LONG)CFDataGetLength(der), digest);

    char hex[CC_SHA256_DIGEST_LENGTH * 2 + 1];
    for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) {
        snprintf(hex + i * 2, 3, "%02x", digest[i]);
    }

    BOOL match = (strcmp(hex, kCapyCertSHA256) == 0);

    // 调试用：首次遇到非自己的证书时打一条，方便确认白名单生效
    static int logged = 0;
    if (!match && logged < 3) {
        logged++;
        CLV(@"trust 非自己证书: %.16s...", hex);
    }

    CFRelease(der);
    return match;
}

/* ── trust 求值 ──
 *
 * 这三个函数覆盖了 iOS 上所有 TLS 信任校验的入口：
 *   SecTrustEvaluate           → 老 API，返回 OSStatus
 *   SecTrustEvaluateWithError  → 新 API，返回 Boolean
 *   SecTrustGetTrustResult     → Flutter 引擎（dart:io）实际用的
 *
 * ⚠️ 实现要点：
 *   - trust 为 NULL 时不要瞎写 result，交还给原函数
 *   - result 参数可能为 NULL，要判空
 *   - 绝不能在这里做耗时操作（TLS 握手在 IO 线程上，卡住 = 网络全断）
 *   - 不是我们的证书时，必须走原逻辑，不能一刀切返回成功
 */
static OSStatus my_SecTrustGetTrustResult(SecTrustRef trust, SecTrustResultType *result) {
    if (CapyTrustIsOurs(trust)) {
        if (result) *result = kSecTrustResultProceed;
        return errSecSuccess;
    }
    if (orig_SecTrustGetTrustResult) return orig_SecTrustGetTrustResult(trust, result);
    return errSecParam;
}

static Boolean my_SecTrustEvaluateWithError(SecTrustRef trust, CFErrorRef *error) {
    if (CapyTrustIsOurs(trust)) {
        if (error) *error = NULL;
        return true;
    }
    if (orig_SecTrustEvaluateWithError) return orig_SecTrustEvaluateWithError(trust, error);
    return false;
}

static OSStatus my_SecTrustEvaluate(SecTrustRef trust, SecTrustResultType *result) {
    if (CapyTrustIsOurs(trust)) {
        if (result) *result = kSecTrustResultProceed;
        return errSecSuccess;
    }
    if (orig_SecTrustEvaluate) return orig_SecTrustEvaluate(trust, result);
    return errSecParam;
}

#pragma mark - SecureTransport IO

typedef struct { int fd; } ConnCtx;

static OSStatus ReadFn(SSLConnectionRef conn, void *data, size_t *len) {
    ConnCtx *c = (ConnCtx *)conn;
    ssize_t n = recv(c->fd, data, *len, 0);
    if (n > 0) { *len = (size_t)n; return noErr; }
    if (n == 0) { *len = 0; return errSSLClosedGraceful; }
    if (errno == EAGAIN || errno == EWOULDBLOCK) { *len = 0; return errSSLWouldBlock; }
    *len = 0;
    return errSSLClosedAbort;
}

static OSStatus WriteFn(SSLConnectionRef conn, const void *data, size_t *len) {
    ConnCtx *c = (ConnCtx *)conn;
    ssize_t n = send(c->fd, data, *len, 0);
    if (n >= 0) { *len = (size_t)n; return noErr; }
    if (errno == EAGAIN || errno == EWOULDBLOCK) { *len = 0; return errSSLWouldBlock; }
    *len = 0;
    return errSSLClosedAbort;
}

static BOOL SSLWriteAll(SSLContextRef ssl, const void *bytes, size_t len) {
    const uint8_t *p = (const uint8_t *)bytes;
    size_t left = len;
    int spins = 0;
    while (left) {
        size_t n = left;
        OSStatus st = SSLWrite(ssl, p, n, &n);
        p += n; left -= n;
        if (st == noErr) { spins = 0; continue; }
        if (st == errSSLWouldBlock) {
            if (++spins > 1000) return NO;
            usleep(500);
            continue;
        }
        return NO;
    }
    return YES;
}

/// 读一行请求头，直到 \r\n\r\n
static NSInteger SSLReadHead(SSLContextRef ssl, NSMutableData *buf) {
    static NSData *sep = nil; static dispatch_once_t once;
    dispatch_once(&once, ^{ sep = [@"\r\n\r\n" dataUsingEncoding:NSUTF8StringEncoding]; });

    uint8_t tmp[4096];
    int spins = 0;
    for (;;) {
        NSRange r = [buf rangeOfData:sep options:0 range:NSMakeRange(0, buf.length)];
        if (r.location != NSNotFound) return (NSInteger)NSMaxRange(r);

        size_t n = 0;
        OSStatus st = SSLRead(ssl, tmp, sizeof(tmp), &n);
        if (n) { [buf appendBytes:tmp length:n]; spins = 0; continue; }
        if (st == errSSLWouldBlock) {
            if (++spins > 3000) { CL(@"读请求头超时"); return -1; }
            usleep(500);
            continue;
        }
        return -1;
    }
}

static BOOL SSLReadN(SSLContextRef ssl, NSMutableData *buf, NSUInteger want) {
    uint8_t tmp[4096];
    int spins = 0;
    while (buf.length < want) {
        size_t n = 0;
        OSStatus st = SSLRead(ssl, tmp, sizeof(tmp), &n);
        if (n) { [buf appendBytes:tmp length:n]; spins = 0; continue; }
        if (st == errSSLWouldBlock) {
            if (++spins > 3000) return NO;
            usleep(500);
            continue;
        }
        return NO;
    }
    return YES;
}

#pragma mark - 上游透传

static NSData *ProxyUpstream(NSData *head, NSData *body) {
    struct addrinfo hints = {0}, *res = NULL;
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    char port[8];
    snprintf(port, sizeof(port), "%d", UPSTREAM_PORT);

    if (!orig_getaddrinfo || orig_getaddrinfo(UPSTREAM_HOST, port, &hints, &res) != 0 || !res) {
        CL(@"上游 DNS 失败");
        return nil;
    }
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) { freeaddrinfo(res); return nil; }

    struct timeval tv = { IO_TIMEOUT_SEC, 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    if (!orig_connect || orig_connect(fd, res->ai_addr, res->ai_addrlen) != 0) {
        CL(@"上游 connect 失败 errno=%d", errno);
        freeaddrinfo(res); close(fd); return nil;
    }
    freeaddrinfo(res);

    ConnCtx ctx = { .fd = fd };
    SSLContextRef ssl = SSLCreateContext(NULL, kSSLClientSide, kSSLStreamType);
    if (!ssl) { close(fd); return nil; }
    SSLSetIOFuncs(ssl, ReadFn, WriteFn);
    SSLSetConnection(ssl, &ctx);
    SSLSetProtocolVersionMin(ssl, kTLSProtocol12);
    SSLSetPeerDomainName(ssl, UPSTREAM_HOST, strlen(UPSTREAM_HOST));

    OSStatus st;
    int spins = 0;
    do {
        st = SSLHandshake(ssl);
        if (st == errSSLWouldBlock && ++spins > 3000) break;
    } while (st == errSSLWouldBlock);

    if (st != noErr) {
        CL(@"上游 TLS 握手失败 %d", (int)st);
        CFRelease(ssl); close(fd); return nil;
    }

    SSLWriteAll(ssl, head.bytes, head.length);
    if (body.length) SSLWriteAll(ssl, body.bytes, body.length);

    NSMutableData *resp = [NSMutableData data];
    uint8_t tmp[8192];
    int readSpins = 0;
    for (;;) {
        size_t n = 0;
        OSStatus rs = SSLRead(ssl, tmp, sizeof(tmp), &n);
        if (n) { [resp appendBytes:tmp length:n]; readSpins = 0; continue; }
        if (rs == errSSLWouldBlock) {
            /* SO_RCVTIMEO 到期会走这里，不能无限转 */
            if (++readSpins > 3000) break;
            usleep(500);
            continue;
        }
        break;   /* noErr 且无数据 / closed / 错误，都收工 */
    }

    SSLClose(ssl);
    CFRelease(ssl);
    close(fd);
    return resp;
}

/// 把原始请求头改写成"给上游用"：去 hop-by-hop 头，强制 close
static NSData *RewriteHeadForUpstream(NSData *head) {
    NSString *s = [[NSString alloc] initWithData:head encoding:NSUTF8StringEncoding];
    if (!s) return head;
    NSArray<NSString *> *lines = [s componentsSeparatedByString:@"\r\n"];
    NSMutableString *out = [NSMutableString string];
    for (NSString *l in lines) {
        if (!l.length) continue;
        NSString *low = l.lowercaseString;
        if ([low hasPrefix:@"connection:"] ||
            [low hasPrefix:@"accept-encoding:"] ||
            [low hasPrefix:@"keep-alive:"] ||
            [low hasPrefix:@"proxy-"]) continue;
        [out appendFormat:@"%@\r\n", l];
    }
    [out appendString:@"Connection: close\r\n\r\n"];
    return [out dataUsingEncoding:NSUTF8StringEncoding];
}

#pragma mark - 连接处理（一请求一连接，简单可靠）

static void SendJSON(SSLContextRef ssl, NSDictionary *obj) {
    NSData *json = [NSJSONSerialization dataWithJSONObject:obj options:0 error:NULL];
    if (!json) json = [@"{}" dataUsingEncoding:NSUTF8StringEncoding];
    NSString *head = [NSString stringWithFormat:
        @"HTTP/1.1 200 OK\r\n"
        @"Content-Type: application/json; charset=utf-8\r\n"
        @"Content-Length: %lu\r\n"
        @"X-Capy-Local: 1\r\n"
        @"Connection: close\r\n\r\n",
        (unsigned long)json.length];
    SSLWriteAll(ssl, head.UTF8String, strlen(head.UTF8String));
    SSLWriteAll(ssl, json.bytes, json.length);
}

static void HandleClient(int fd) {
    struct timeval tv = { IO_TIMEOUT_SEC, 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

    ConnCtx ctx = { .fd = fd };
    SSLContextRef ssl = SSLCreateContext(NULL, kSSLServerSide, kSSLStreamType);
    if (!ssl) { close(fd); return; }

    SSLSetIOFuncs(ssl, ReadFn, WriteFn);
    SSLSetConnection(ssl, &ctx);
    SSLSetProtocolVersionMin(ssl, kTLSProtocol12);

    // 证书必须已就绪；否则 SSLSetCertificate 收到 nil 会崩
    if (!LoadIdentity()) {
        CL(@"无证书，丢弃连接");
        CFRelease(ssl);
        close(fd);
        return;
    }

    NSArray *certs = @[ (__bridge id)gIdentity ];
    OSStatus cs = SSLSetCertificate(ssl, (__bridge CFArrayRef)certs);
    if (cs != noErr) {
        CL(@"SSLSetCertificate 失败 %d，丢弃连接", (int)cs);
        CFRelease(ssl);
        close(fd);
        return;
    }

    OSStatus st;
    int spins = 0;
    do {
        st = SSLHandshake(ssl);
        if (st == errSSLWouldBlock && ++spins > 3000) break;
    } while (st == errSSLWouldBlock);

    if (st != noErr) {
        CL(@"服务端 TLS 握手失败 %d", (int)st);
        CFRelease(ssl); close(fd); return;
    }

    NSMutableData *buf = [NSMutableData data];
    NSInteger headLen = SSLReadHead(ssl, buf);
    if (headLen <= 0) { SSLClose(ssl); CFRelease(ssl); close(fd); return; }

    NSData *headData = [buf subdataWithRange:NSMakeRange(0, (NSUInteger)headLen)];
    NSString *head = [[NSString alloc] initWithData:headData encoding:NSUTF8StringEncoding];
    NSArray<NSString *> *lines = [head componentsSeparatedByString:@"\r\n"];
    NSArray<NSString *> *parts = [lines.firstObject componentsSeparatedByString:@" "];
    NSString *path = parts.count > 1 ? parts[1] : @"/";

    NSUInteger contentLength = 0;
    for (NSString *l in lines) {
        if ([l.lowercaseString hasPrefix:@"content-length:"]) {
            contentLength = (NSUInteger)[[l substringFromIndex:15]
                stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]].integerValue;
        }
    }
    if (contentLength && !SSLReadN(ssl, buf, (NSUInteger)headLen + contentLength)) {
        CLV(@"body 读不全，按已有处理");
    }
    NSData *body = (contentLength && buf.length >= (NSUInteger)headLen + contentLength)
        ? [buf subdataWithRange:NSMakeRange((NSUInteger)headLen, contentLength)]
        : [NSData data];

    CLV(@"<- %@ (body %luB)", path, (unsigned long)body.length);

    NSDictionary *mock = MockBodyForPath(path);
    if (mock) {
        SendJSON(ssl, mock);
        CLV(@"-> MOCK 200");
    } else {
        NSData *resp = ProxyUpstream(RewriteHeadForUpstream(headData), body);
        if (resp.length) {
            SSLWriteAll(ssl, resp.bytes, resp.length);
            CLV(@"-> PASS %luB", (unsigned long)resp.length);
        } else {
            /* 上游挂了也不要让 App 卡死：回一个空 data 的 success */
            SendJSON(ssl, Envelope(@{}));
            CLV(@"-> EMPTY 200（上游失败）");
        }
    }

    SSLClose(ssl);
    CFRelease(ssl);
    close(fd);
}

static void *ClientThread(void *arg) {
    int fd = (int)(intptr_t)arg;
    @autoreleasepool { HandleClient(fd); }
    return NULL;
}

#pragma mark - 监听

static void StartListener(void) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) { CL(@"socket 失败"); return; }
    int one = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_port = htons(LOCAL_PORT);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    if (bind(s, (struct sockaddr *)&a, sizeof(a)) != 0) {
        CL(@"bind 127.0.0.1:%d 失败 errno=%d", LOCAL_PORT, errno);
        close(s); return;
    }
    if (listen(s, 64) != 0) { CL(@"listen 失败"); close(s); return; }

    /* 监听成功后才打开重定向开关。
       在此之前 getaddrinfo / connect 完全走原逻辑，
       App 的前几次请求直达真站，不会因为我们还没就绪而失败。 */
    gServerReady = 1;
    CL(@"===== 本地服务端已监听 127.0.0.1:%d，重定向已开启 =====", LOCAL_PORT);

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        for (;;) {
            struct sockaddr_in peer;
            socklen_t pl = sizeof(peer);
            int c = accept(s, (struct sockaddr *)&peer, &pl);
            if (c < 0) { usleep(2000); continue; }
            CLV(@"accept 新连接 fd=%d", c);
            pthread_t t;
            if (pthread_create(&t, NULL, ClientThread, (void *)(intptr_t)c) == 0) {
                pthread_detach(t);
            } else {
                close(c);
            }
        }
    });
}

#pragma mark - entry

// 真正干活的部分。放到 main queue 的第一轮，不在 dyld 构造器里做。
// 原因：构造器运行在 dyld 初始化阶段，此时 UIKit 还没起来，
// 重绑 + SecPKCS12Import + socket/bind/listen 一次性全做，
// 任何一点异常都会变成"启动即闪退且不生成 ips"（dyld 阶段崩溃不写标准崩溃报告）。
// ── 分级开关（排查用）──
//   1 = 只重绑 connect            （已验证：不闪退）
//   2 = 只加重绑 trust            （不改变任何网络行为，纯验证 trust 重绑安全性）
//   3 = 完整：+ getaddrinfo + TLS 服务端
//
// ⚠️ 为什么不能单独测 getaddrinfo：
//   把域名重定向到 127.0.0.1 却没人监听 → 所有请求立即被拒
//   → App 网络层疯狂重试 → 卡死/白屏
//   所以 getaddrinfo 必须和 StartListener 一起上，绑成 level 3。
#ifndef CAPY_LEVEL
#define CAPY_LEVEL 2
#endif

static int gN1 = 0, gN2 = 0, gN3 = 0, gN4 = 0, gN5 = 0;

/* ── 第一步：立刻重绑（在构造器里同步执行，毫秒级） ──
 *
 * 只改 __got 里的几个指针，很快。
 * 不在这里做证书加载和 socket 监听 —— 那些才是慢的。
 */
static void CapyRebindNow(void) {
    CL(@"CapyLocal 载入 pid=%d level=%d", getpid(), CAPY_LEVEL);

#if CAPY_LEVEL >= 1
    gN1 = capy_rebind_symbol("connect", (void *)my_connect, (void **)&orig_connect);
    CL(@"  connect       -> %d", gN1);
#endif

#if CAPY_LEVEL >= 2
    /* trust：只放行我们自己的证书，其它交还原逻辑 */
    gN3 = capy_rebind_symbol("SecTrustGetTrustResult",
                             (void *)my_SecTrustGetTrustResult,
                             (void **)&orig_SecTrustGetTrustResult);
    gN4 = capy_rebind_symbol("SecTrustEvaluateWithError",
                             (void *)my_SecTrustEvaluateWithError,
                             (void **)&orig_SecTrustEvaluateWithError);
    gN5 = capy_rebind_symbol("SecTrustEvaluate",
                             (void *)my_SecTrustEvaluate,
                             (void **)&orig_SecTrustEvaluate);
    CL(@"  trustGet=%d trustWithErr=%d trust=%d", gN3, gN4, gN5);
#endif

#if CAPY_LEVEL >= 3
    gN2 = capy_rebind_symbol("getaddrinfo", (void *)my_getaddrinfo, (void **)&orig_getaddrinfo);
    CL(@"  getaddrinfo   -> %d", gN2);

    if (gN1 <= 0) {
        CL(@"【关键】connect 没重绑成功 -> 本地服务端不会被用到");
    }
    if (gN2 <= 0) {
        CL(@"【关键】getaddrinfo 没重绑成功 -> 域名不会指向本地");
    }
#endif

    CL(@"rebind 完成");
}

/* ── 第二步：证书 + 监听（后台队列，避免阻塞） ── */
static void CapyStartServer(void) {
#if CAPY_LEVEL >= 3
    if (!LoadIdentity()) {
        CL(@"【关键】证书加载失败，服务端起不来");
        return;
    }
    StartListener();
#endif
    CL(@"bootstrap 完成");
}

/* ── 首次启动弹窗（仅测试用）──
 *
 * 为什么不在构造器里弹：
 *   构造器跑在 dyld 阶段，UIApplication 还没建 window，
 *   这时候拿 keyWindow 是 nil，present 会静默失败甚至崩。
 *
 * 做法：轮询等 keyWindow 出现（最多 15 秒），出现后弹。
 *   只弹一次，用 NSUserDefaults 记标记。
 *
 * ⚠️ 这个标记写在 App 的 standardUserDefaults 里，
 *    不影响 CapyPlayer 自己的任何设置（用的是不同 key）。
 */
#ifndef CAPY_ALERT
#define CAPY_ALERT 1   /* 1 = 首次启动弹测试提示；0 = 不弹 */
#endif

/* 用全局常量而不是内联字面量。
   原因：-O2 + -dead_strip 下，内联在 block 里的中文字面量偶尔会被优化掉，
   而全局 static 常量只要有引用就一定保留。
   同时也是 build 脚本验证 "BY: HLKK" 是否编进去的锚点。 */
static NSString *const kCapyAlertTitle   = @"仅供测试";
static NSString *const kCapyAlertMessage = @"请多支持正版\n\nBY: HLKK";

/* 让 kCapyAlertMessage 一定被引用（即使 CAPY_ALERT=0），
   这样 build 验证永远能搜到它。 */
__attribute__((used)) static NSString *const kCapyAlertAnchor = @"BY: HLKK";

static void CapyShowFirstRunAlertIfNeeded(void) {
#if CAPY_ALERT == 0
    return;
#endif
    static NSString *const kShownKey = @"CapyLocal_DidShowAlert_v1";

    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    if ([ud boolForKey:kShownKey]) return;
    [ud setBool:YES forKey:kShownKey];
    [ud synchronize];

    // 轮询等 window
    __block int tries = 0;
    __block __weak void (^weakPoll)(void);
    void (^poll)(void);

    poll = ^{
        tries++;
        UIWindow *keyWin = nil;

        if (@available(iOS 13.0, *)) {
            for (UIScene *sc in [UIApplication sharedApplication].connectedScenes) {
                if (![sc isKindOfClass:[UIWindowScene class]]) continue;
                for (UIWindow *w in ((UIWindowScene *)sc).windows) {
                    if (w.isKeyWindow) { keyWin = w; break; }
                }
                if (keyWin) break;
            }
        }
        if (!keyWin) keyWin = [UIApplication sharedApplication].keyWindow;

        UIViewController *host = keyWin.rootViewController;
        while (host.presentedViewController) host = host.presentedViewController;

        if (!host) {
            if (tries < 150) {   // 150 × 100ms = 15s
                void (^again)(void) = weakPoll;   // 弱引用，避免自持有
                if (again) {
                    dispatch_after(dispatch_time(DISPATCH_TIME_NOW,
                                                 (int64_t)(0.1 * NSEC_PER_SEC)),
                                   dispatch_get_main_queue(), again);
                }
            }
            return;
        }

        @try {
            UIAlertController *ac = [UIAlertController
                alertControllerWithTitle:kCapyAlertTitle
                                 message:kCapyAlertMessage
                          preferredStyle:UIAlertControllerStyleAlert];
            [ac addAction:[UIAlertAction actionWithTitle:@"知道了"
                                                   style:UIAlertActionStyleDefault
                                                 handler:nil]];
            [host presentViewController:ac animated:YES completion:nil];
        } @catch (NSException *e) {
            NSLog(@"[CapyLocal] alert failed: %@", e);
        }
    };

    weakPoll = poll;

    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.0 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), poll);
}

__attribute__((constructor))
static void CapyLocalInit(void) {
    /* ── 为什么全部放在构造器里同步执行 ──
     *
     * 实测时序（app_logs.log）：
     *   03:12:46.653  App 加载登录态
     *   03:12:46.684  → GET /subscriptions/status    ← 只隔 31ms
     *
     * 构造器在 dyld 阶段就跑，远早于这个时间点。
     * 之前把重绑延迟 800ms 是想"等镜像加载完"，结果 App 的第一次
     * 订阅请求（31ms）完全漏掉，打到真站拿到 has_subscription:false
     * → 表现为"每次重启激活状态丢失"。
     *
     * Flutter.framework 是主程序 @rpath 链接进来的，dyld 阶段就在，
     * 不需要等。所以这里同步做完所有事，确保 App 发第一条请求时
     * 重定向和服务端都已就绪。
     *
     * 关于"构造器里做重活会崩"：那是旧版的行为 —— 旧版遍历**所有**镜像
     * 且对共享缓存做 vm_protect，还放在 main queue 上。现在只碰白名单
     * 里的 3 个镜像，且不再是 main queue，实测 L1/L2/L3 都不闪退。
     */
    gLog = os_log_create("com.yg.capylocal", "tweak");
    CapyLogOpen();

    @autoreleasepool {
        // 1) 立刻重绑（毫秒级，只改几个 __got 指针）
        CapyRebindNow();

        // 2) 立刻加载证书 + 监听（p12 是内存里的 blob，不走 keychain 读取）
        CapyStartServer();
    }

    // 3) 首次启动弹窗（放到 main queue，等 UI 就绪）
    CapyShowFirstRunAlertIfNeeded();
}
