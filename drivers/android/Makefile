# SPDX-License-Identifier: GPL-2.0-only
ccflags-y += -I$(src)			# needed for trace events

# clang 22 never finishes binder.c with the GKI AutoFDO profile and the
# flow-sensitive discriminators (clang 18, which Android uses, is fine), so
# newer clang builds it with the profile alone.
AUTOFDO_FS_DISCRIMINATORS_binder.o := $(if $(call clang-min-version, 190000),n)

obj-$(CONFIG_ANDROID_BINDERFS)		+= binderfs.o
obj-$(CONFIG_ANDROID_BINDER_IPC)	+= binder.o binder_alloc.o
obj-$(CONFIG_ANDROID_BINDER_IPC_SELFTEST) += binder_alloc_selftest.o
obj-$(CONFIG_ANDROID_DEBUG_SYMBOLS)	+= android_debug_symbols.o
obj-$(CONFIG_ANDROID_VENDOR_HOOKS) += vendor_hooks.o
obj-$(CONFIG_ANDROID_DEBUG_KINFO)	+= debug_kinfo.o
obj-$(CONFIG_ANDROID_WRAPFD)		+= wrapfd.o
obj-$(CONFIG_ANDROID_WRAPFD_KUNIT_TEST)	+= tests/
