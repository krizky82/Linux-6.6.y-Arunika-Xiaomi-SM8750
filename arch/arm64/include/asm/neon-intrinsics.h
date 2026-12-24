/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (C) 2018 Linaro, Ltd. <ard.biesheuvel@linaro.org>
 */

#ifndef __ASM_NEON_INTRINSICS_H
#define __ASM_NEON_INTRINSICS_H

#include <asm-generic/int-ll64.h>

/*
 * In the kernel, u64/s64 are [un]signed long long, not [un]signed long.
 * So by redefining these macros to the former, we can force gcc-stdint.h
 * to define uint64_t / in64_t in a compatible manner.
 */

#ifdef __INT64_TYPE__
#undef __INT64_TYPE__
#define __INT64_TYPE__		long long
#endif

#ifdef __UINT64_TYPE__
#undef __UINT64_TYPE__
#define __UINT64_TYPE__		unsigned long long
#endif

/*
 * genksyms chokes on the ARM NEON instrinsics system header, but we
 * don't export anything it defines anyway, so just disregard when
 * genksyms execute.
 */
#ifndef __GENKSYMS__
/*
 * Since clang 24 these FP8 helpers are compiler builtins that take
 * [unsigned] long. arm_neon.h declares them with [u]int64_t, which is
 * [unsigned] long long here (see above), so the declarations conflict.
 * The kernel does not use them: rename the declarations out of the way.
 */
#if defined(CONFIG_CC_IS_CLANG) && CONFIG_CLANG_VERSION >= 240000
#define __arm_set_fpm_lscale	__kernel_unused_arm_set_fpm_lscale
#define __arm_set_fpm_nscale	__kernel_unused_arm_set_fpm_nscale
#define __arm_set_fpm_lscale2	__kernel_unused_arm_set_fpm_lscale2
#endif
#include <arm_neon.h>
#undef __arm_set_fpm_lscale
#undef __arm_set_fpm_nscale
#undef __arm_set_fpm_lscale2
#endif

#ifdef CONFIG_CC_IS_CLANG
#pragma clang diagnostic ignored "-Wincompatible-pointer-types"
#endif

#endif /* __ASM_NEON_INTRINSICS_H */
