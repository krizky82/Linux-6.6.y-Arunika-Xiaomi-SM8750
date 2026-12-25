// SPDX-License-Identifier: GPL-2.0-only

#include <linux/crc32.h>
#include <linux/linkage.h>
#include <linux/minmax.h>
#include <linux/sizes.h>

#include <asm/alternative.h>
#include <asm/cpufeature.h>
#include <asm/neon.h>
#include <asm/simd.h>

// The minimum input length to consider the 4-way interleaved code path
static const size_t min_len = 1024;

/*
 * Arunika: before 6.8 the kernel can't be preempted and runs no softirqs
 * between kernel_neon_begin() and kernel_neon_end(), so go in steps. Must be a
 * multiple of 64.
 */
static const size_t max_chunk = SZ_16K;

asmlinkage u32 crc32_le_arm64(u32 crc, unsigned char const *p, size_t len);
asmlinkage u32 crc32c_le_arm64(u32 crc, unsigned char const *p, size_t len);
asmlinkage u32 crc32_be_arm64(u32 crc, unsigned char const *p, size_t len);

asmlinkage u32 crc32_le_arm64_4way(u32 crc, unsigned char const *p, size_t len);
asmlinkage u32 crc32c_le_arm64_4way(u32 crc, unsigned char const *p, size_t len);
asmlinkage u32 crc32_be_arm64_4way(u32 crc, unsigned char const *p, size_t len);

#define crc32_4way(func, crc, p, len)					\
	while (len >= min_len && cpu_have_named_feature(PMULL) &&	\
	       may_use_simd()) {					\
		size_t chunk = min(round_down(len, 64), max_chunk);	\
									\
		kernel_neon_begin();					\
		crc = func(crc, p, chunk);				\
		kernel_neon_end();					\
									\
		p += chunk;						\
		len -= chunk;						\
	}

u32 __pure crc32_le(u32 crc, unsigned char const *p, size_t len)
{
	if (!alternative_has_cap_likely(ARM64_HAS_CRC32))
		return crc32_le_base(crc, p, len);

	crc32_4way(crc32_le_arm64_4way, crc, p, len);

	return len ? crc32_le_arm64(crc, p, len) : crc;
}

u32 __pure __crc32c_le(u32 crc, unsigned char const *p, size_t len)
{
	if (!alternative_has_cap_likely(ARM64_HAS_CRC32))
		return __crc32c_le_base(crc, p, len);

	crc32_4way(crc32c_le_arm64_4way, crc, p, len);

	return len ? crc32c_le_arm64(crc, p, len) : crc;
}

u32 __pure crc32_be(u32 crc, unsigned char const *p, size_t len)
{
	if (!alternative_has_cap_likely(ARM64_HAS_CRC32))
		return crc32_be_base(crc, p, len);

	crc32_4way(crc32_be_arm64_4way, crc, p, len);

	return len ? crc32_be_arm64(crc, p, len) : crc;
}
