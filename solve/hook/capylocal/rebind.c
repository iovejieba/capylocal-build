/* rebind.c — 指针匹配式符号重绑（兼容 chained fixups / arm64e PAC）
 *
 * 为什么不用教科书版 fishhook：
 *   Flutter.framework 用的是 LC_DYLD_CHAINED_FIXUPS。
 *   chained fixups 下 GOT 槽不走 LC_DYSYMTAB 的 indirect symbol table，
 *   老 fishhook 拿不到符号名。
 *
 * 这里用指针值匹配：
 *   1) dlsym(RTLD_DEFAULT, name) 拿真实地址（重绑前一定是真的）
 *   2) 扫每个 image 的 __got / __auth_got / __la_symbol_ptr / __auth_ptr
 *   3) 槽里的值 == 真实地址 -> 写入我们的实现
 *
 * ⚠️ 地址计算（这里曾经写错导致启动即闪退）：
 *   sect->offset 是**文件偏移**，不是虚拟机地址。
 *   只有 vmaddr == fileoff 时两者才相等（我们自己编的 dylib 恰好如此），
 *   对 Flutter.framework 这类 vmaddr != fileoff 的镜像，
 *   用 offset 会算到错误的地址 —— 读会崩，写会破坏内存。
 *
 *   正确做法：
 *     runtimeAddr = imageBase + (sect->addr - textSeg->vmaddr)
 *   其中 imageBase 就是 mach header 的运行期地址（slide 已包含）。
 *
 *   另外：只处理本进程可写的 image。dyld 共享缓存里的系统框架
 *   vm_protect 会失败，直接跳过，绝不去读/写。
 */

#include "rebind.h"

#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach/mach.h>
#include <mach/vm_prot.h>
#include <dlfcn.h>
#include <string.h>
#include <stdio.h>
#include <stdint.h>
#include <ptrauth.h>

static uintptr_t strip_ptr(uintptr_t p) {
#if defined(__arm64e__)
    return (uintptr_t)ptrauth_strip((void *)p, ptrauth_key_asia);
#else
    return p;
#endif
}

static uintptr_t sign_ptr(uintptr_t p, int authenticated) {
#if defined(__arm64e__)
    if (authenticated) {
        return (uintptr_t)ptrauth_sign_unauthenticated((void *)p, ptrauth_key_asia, 0);
    }
    return (uintptr_t)ptrauth_strip((void *)p, ptrauth_key_asia);
#else
    (void)authenticated;
    return p;
#endif
}

/// 返回 __TEXT 段的 vmaddr（镜像基址对应的虚拟地址），失败返回 -1
static int64_t text_vmaddr(const struct mach_header_64 *mh) {
    const struct load_command *lc =
        (const struct load_command *)((const char *)mh + sizeof(struct mach_header_64));
    for (uint32_t i = 0; i < mh->ncmds; i++) {
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
            if (strcmp(seg->segname, "__TEXT") == 0) return (int64_t)seg->vmaddr;
        }
        lc = (const struct load_command *)((const char *)lc + lc->cmdsize);
    }
    return -1;
}

static void rebind_in_image(const struct mach_header_64 *mh,
                            uintptr_t target, void *replacement, int *hits) {
    int64_t base_vm = text_vmaddr(mh);
    if (base_vm < 0) return;

    // mach header 的运行期地址；镜像内某 VM 地址 = mhBase + (addr - base_vm)
    uintptr_t mhBase = (uintptr_t)mh;

    const struct load_command *lc =
        (const struct load_command *)((const char *)mh + sizeof(struct mach_header_64));

    for (uint32_t i = 0; i < mh->ncmds; i++) {
        if (lc->cmd != LC_SEGMENT_64) {
            lc = (const struct load_command *)((const char *)lc + lc->cmdsize);
            continue;
        }
        const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
        const struct section_64 *sect =
            (const struct section_64 *)((const char *)seg + sizeof(struct segment_command_64));

        for (uint32_t j = 0; j < seg->nsects; j++, sect++) {
            const char *sn = sect->sectname;
            int is_auth  = (strcmp(sn, "__auth_got") == 0) || (strcmp(sn, "__auth_ptr") == 0);
            int is_plain = (strcmp(sn, "__got") == 0) || (strcmp(sn, "__la_symbol_ptr") == 0);
            if (!is_auth && !is_plain) continue;
            if (sect->size == 0) continue;

            uintptr_t start = mhBase + (uintptr_t)((int64_t)sect->addr - base_vm);
            uintptr_t end   = start + sect->size;

            vm_address_t page = start & ~((vm_address_t)vm_page_size - 1);
            vm_size_t span    = (vm_size_t)((end - page) + vm_page_size - 1)
                                & ~((vm_size_t)vm_page_size - 1);

            /* 先试写权限。共享缓存里的系统框架会失败 -> 直接跳过，
               绝不去碰无法确认可写的区域。 */
            kern_return_t kr = vm_protect(mach_task_self(), page, span, false,
                                          VM_PROT_READ | VM_PROT_WRITE);
            if (kr != KERN_SUCCESS) continue;

            // 逐槽比对，命中才替换
            uintptr_t *p = (uintptr_t *)start;
            for (; (uintptr_t)p < end; p++) {
                uintptr_t cur;
                memcpy(&cur, p, sizeof(cur));       // 避免未对齐/越界读
                if (strip_ptr(cur) != target) continue;
                uintptr_t nv = sign_ptr((uintptr_t)replacement, is_auth);
                memcpy(p, &nv, sizeof(nv));
                (*hits)++;
            }

            // 恢复只读（原 __DATA_CONST 就是 RX/R）
            vm_protect(mach_task_self(), page, span, false, VM_PROT_READ);
        }
        lc = (const struct load_command *)((const char *)lc + lc->cmdsize);
    }
}

int capy_rebind_symbol(const char *name, void *replacement, void **original_out) {
    void *real = dlsym(RTLD_DEFAULT, name);
    if (!real) {
        char buf[128];
        snprintf(buf, sizeof(buf), "_%s", name);
        real = dlsym(RTLD_DEFAULT, buf);
    }
    if (!real) return -1;                       /* -1 = 符号不存在 */

    if (original_out && *original_out == NULL) *original_out = real;

    uintptr_t target = strip_ptr((uintptr_t)real);
    int hits = 0;

    /* _dyld_image_count 在别的线程 dlopen 时可能变化，读一次就固定 */
    uint32_t n = _dyld_image_count();
    for (uint32_t i = 0; i < n; i++) {
        const struct mach_header *hdr = _dyld_get_image_header(i);
        if (!hdr || hdr->magic != MH_MAGIC_64) continue;

        /* 只处理主程序、我们自己、以及 Flutter 引擎。
           别的镜像（尤其 App Store 加密过的、或运行时才 dlopen 的）
           碰了容易出问题。 */
        const char *imgname = _dyld_get_image_name(i);
        if (!imgname) continue;

        int ok = 0;
        if (strstr(imgname, "/Runner") != NULL)             ok = 1;
        if (strstr(imgname, "CapyLocal") != NULL)           ok = 1;
        if (strstr(imgname, "Flutter.framework") != NULL)   ok = 1;
        if (!ok) continue;

        rebind_in_image((const struct mach_header_64 *)hdr, target, replacement, &hits);
    }
    return hits;
}
