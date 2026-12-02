/* rebind.h — 极简 fishhook（Mach-O 惰性符号重绑定）
 *
 * 为什么不用 MSHookFunction：
 *   connect / getaddrinfo / SecTrustGetTrustResult 都在 dyld 共享缓存里，
 *   是只读映射。inline hook 需要改共享缓存页，越狱环境下不稳、且容易被
 *   系统完整性检查打断。
 *
 *   Flutter 引擎（Flutter.framework）把它们作为 **未定义导入符号** 使用
 *   （已核对符号表：_connect / _getaddrinfo / _SecTrustGetTrustResult 都是 UNDEF），
 *   运行时通过 __la_symbol_ptr / __got 里的指针跳到真实实现。
 *   只要把那个指针改写掉，就等于只给"本进程"换了实现，不动共享缓存。
 *
 * 这正是 fishhook 的原理。这里实现最小可用版：
 *   - 遍历所有已加载 image
 *   - 找 LC_SYMTAB + LC_DYSYMTAB.indirectsymoff + __la_symbol_ptr/__got section
 *   - 命中符号名就把指针替换成我们的实现，并保留原指针
 */

#pragma once

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/// 把 image 内所有对该符号的引用重绑到 replacement。
/// 返回被改写的指针个数（0 = 没找到，符号可能不是导入而是内联/静态链接）。
int capy_rebind_symbol(const char *name, void *replacement, void **original_out);

/// 批量重绑，返回成功条数
int capy_rebind_all(void);

#ifdef __cplusplus
}
#endif
