/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (C) 2018 Linaro, Ltd. <ard.biesheuvel@linaro.org>
 */

#ifndef __ASM_NEON_INTRINSICS_H
#define __ASM_NEON_INTRINSICS_H

/*
 * <arm_neon.h> includes <stdint.h>, which defines some C99 types differently
 * from <linux/types.h>, so the latter must not be included into code that uses
 * NEON intrinsics. The kernel's u8/u16/u32/u64 types can be used alongside the
 * C99 ones, so provide those instead.
 */
#include <asm-generic/int-ll64.h>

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

#endif /* __ASM_NEON_INTRINSICS_H */
