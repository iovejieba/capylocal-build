# CapyLocal — Theos Library (dylib)
# 目标: com.feifeiduck.capyplayer
#
# 只产出一个纯 dylib，TrollStore 注入用。
#
# 用 library.mk（不是 tweak.mk），配合 ldid -S 签出带 LC_CODE_SIGNATURE 的 dylib。
# 没有签名槽的 dylib，TrollStore 无法重签，dyld 直接拒绝加载
# （表现为启动瞬间闪退且不生成 ips）。
#
# 不使用 %hook / %hookf（依赖 CydiaSubstrate），
# 因此 TrollStore 环境无需任何 Substrate 运行时。

TARGET = iphone:clang:latest:15.0
ARCHS = arm64

include $(THEOS)/makefiles/common.mk

LIBRARY_NAME = CapyLocal

CapyLocal_FILES = main.mm rebind.c
CapyLocal_CFLAGS = -fobjc-arc -O2 -DCAPY_LEVEL=3 -DCAPY_LOG=1
CapyLocal_CFLAGS += -Wno-unused-variable -Wno-unused-function
CapyLocal_CFLAGS += -Wno-deprecated-declarations
CapyLocal_FRAMEWORKS = Foundation UIKit Security

# Linux 上 Theos 默认调 ld.bfd，它不认 Mach-O（报 "unrecognised emulation mode: llvm"）。
# 必须显式指定 lld。macOS 上用 Apple ld，忽略这个参数也不会报错。
CapyLocal_LDFLAGS = -fuse-ld=lld

include $(THEOS_MAKE_PATH)/library.mk

after-all::
	@echo "==> dylib: $(THEOS_OBJ_DIR)/$(LIBRARY_NAME).dylib"
