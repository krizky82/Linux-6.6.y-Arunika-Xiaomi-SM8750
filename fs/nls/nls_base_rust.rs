// SPDX-License-Identifier: GPL-2.0-only
//! NLS: UTF-8, UTF-32 and UTF-16 conversion.
//!
//! The text converted here comes from outside the kernel: USB string
//! descriptors (`usb_string()`), UFS descriptors, and file names on FAT,
//! exFAT-adjacent and ISO volumes. nls_base.c keeps the exported symbols and
//! calls in here; the algorithms are the ones in nls_base.c, step for step,
//! including what they read and write.

use core::ffi::c_int;

/// `-EILSEQ`.
const EILSEQ: c_int = 84;
/// `-EOVERFLOW`.
const EOVERFLOW: c_int = 75;
/// `-EINVAL`.
const EINVAL: c_int = 22;

/// `UNICODE_MAX` from nls.h.
const UNICODE_MAX: u64 = 0x0010_ffff;
/// `PLANE_SIZE` from nls.h.
const PLANE_SIZE: u64 = 0x0001_0000;

/// `SURROGATE_MASK` from nls_base.c.
const SURROGATE_MASK: u64 = 0xffff_f800;
/// `SURROGATE_PAIR` from nls_base.c.
const SURROGATE_PAIR: u64 = 0x0000_d800;
/// `SURROGATE_LOW` from nls_base.c.
const SURROGATE_LOW: u64 = 0x0000_0400;
/// `SURROGATE_BITS` from nls_base.c.
const SURROGATE_BITS: u64 = 0x0000_03ff;

/// `enum utf16_endian` values from nls.h.
const UTF16_LITTLE_ENDIAN: c_int = 1;
/// See [`UTF16_LITTLE_ENDIAN`].
const UTF16_BIG_ENDIAN: c_int = 2;

/// One row of `utf8_table[]` in nls_base.c.
struct Utf8Table {
    cmask: u64,
    cval: u64,
    shift: u32,
    lmask: u64,
    lval: u64,
}

/// `utf8_table[]` from nls_base.c, without the terminating zero row.
const UTF8_TABLE: [Utf8Table; 6] = [
    Utf8Table { cmask: 0x80, cval: 0x00, shift: 0, lmask: 0x7F, lval: 0 },
    Utf8Table { cmask: 0xE0, cval: 0xC0, shift: 6, lmask: 0x7FF, lval: 0x80 },
    Utf8Table { cmask: 0xF0, cval: 0xE0, shift: 12, lmask: 0xFFFF, lval: 0x800 },
    Utf8Table { cmask: 0xF8, cval: 0xF0, shift: 18, lmask: 0x1F_FFFF, lval: 0x1_0000 },
    Utf8Table { cmask: 0xFC, cval: 0xF8, shift: 24, lmask: 0x3FF_FFFF, lval: 0x20_0000 },
    Utf8Table { cmask: 0xFE, cval: 0xFC, shift: 30, lmask: 0x7FFF_FFFF, lval: 0x400_0000 },
];

/// Decode one UTF-8 sequence.
///
/// # Safety
/// `s` must point to at least `max(inlen, 1)` readable bytes: like the C
/// version, the first byte is read before `inlen` is looked at.
unsafe fn utf8_to_utf32_raw(s: *const u8, inlen: c_int, pu: &mut u32) -> c_int {
    // SAFETY: the caller guarantees at least one readable byte.
    let c0 = u64::from(unsafe { s.read() });
    let mut l = c0;
    let mut nc: c_int = 0;

    for t in UTF8_TABLE.iter() {
        nc = nc.wrapping_add(1);
        if c0 & t.cmask == t.cval {
            l &= t.lmask;
            if l < t.lval || l > UNICODE_MAX || (l & SURROGATE_MASK) == SURROGATE_PAIR {
                return -EILSEQ;
            }
            // l <= UNICODE_MAX here, so it fits.
            *pu = l as u32;
            return nc;
        }
        if inlen <= nc {
            return -EOVERFLOW;
        }
        // SAFETY: nc < inlen, so byte nc is within the caller's buffer.
        let c = u64::from(unsafe { s.add(nc as usize).read() } ^ 0x80);
        if c & 0xC0 != 0 {
            return -EILSEQ;
        }
        l = (l << 6) | c;
    }
    -EILSEQ
}

/// Encode one code point as UTF-8.
///
/// # Safety
/// `s` must be null or point to at least `maxout` writable bytes.
unsafe fn utf32_to_utf8_raw(u: u32, s: *mut u8, maxout: c_int) -> c_int {
    if s.is_null() {
        return 0;
    }

    let l = u64::from(u);
    if l > UNICODE_MAX || (l & SURROGATE_MASK) == SURROGATE_PAIR {
        return -EILSEQ;
    }

    let mut nc: c_int = 0;
    let mut room = maxout;
    for t in UTF8_TABLE.iter() {
        // <= 0, not == 0: a negative maxout must not count down past zero
        // and write (the C has `&& maxout`, which never stops on -1).
        if room <= 0 {
            break;
        }
        nc = nc.wrapping_add(1);
        if l <= t.lmask {
            // t.shift is 0, 6, ..., 30: the lead byte, then shift / 6
            // continuation bytes, like the C `while (c > 0) { c -= 6; ... }`.
            // SAFETY: nc <= maxout bytes are written in total (one per
            // table row walked), all inside the caller's buffer.
            unsafe { s.write((t.cval | l.wrapping_shr(t.shift)) as u8) };
            let ncont = t.shift / 6;
            for k in 0..ncont {
                // k < shift / 6, so this stays in 0..shift.
                let c = t.shift.wrapping_sub(6u32.wrapping_mul(k.wrapping_add(1)));
                // SAFETY: see above; byte k + 1 of nc.
                unsafe {
                    s.add((k as usize).wrapping_add(1))
                        .write((0x80 | (l.wrapping_shr(c) & 0x3F)) as u8)
                };
            }
            return nc;
        }
        room = room.wrapping_sub(1);
    }
    -EOVERFLOW
}

/// `put_utf16()`: store one UTF-16 unit in the requested byte order.
fn to_utf16_unit(c: u64, endian: c_int) -> u16 {
    let c = c as u16;
    match endian {
        UTF16_LITTLE_ENDIAN => c.to_le(),
        UTF16_BIG_ENDIAN => c.to_be(),
        _ => c,
    }
}

/// `get_utf16()`: read one UTF-16 unit in the given byte order.
fn from_utf16_unit(c: u16, endian: c_int) -> u64 {
    u64::from(match endian {
        UTF16_LITTLE_ENDIAN => u16::from_le(c),
        UTF16_BIG_ENDIAN => u16::from_be(c),
        _ => c,
    })
}

/// `utf8_to_utf32()`.
///
/// # Safety
/// `s` must point to at least `max(inlen, 1)` readable bytes and `pu` must be
/// valid for a write.
#[no_mangle]
pub unsafe extern "C" fn rust_utf8_to_utf32(s: *const u8, inlen: c_int, pu: *mut u32) -> c_int {
    let mut u = 0u32;
    // SAFETY: forwarded from the caller.
    let ret = unsafe { utf8_to_utf32_raw(s, inlen, &mut u) };
    if ret >= 0 {
        // SAFETY: the caller passes a valid pointer.
        unsafe { pu.write(u) };
    }
    ret
}

/// `utf32_to_utf8()`.
///
/// # Safety
/// `s` must be null or point to at least `maxout` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn rust_utf32_to_utf8(u: u32, s: *mut u8, maxout: c_int) -> c_int {
    // SAFETY: forwarded from the caller.
    unsafe { utf32_to_utf8_raw(u, s, maxout) }
}

/// `utf8s_to_utf16s()`.
///
/// # Safety
/// `s` must point to at least `inlen` readable bytes and `pwcs` to at least
/// `maxout` writable UTF-16 units.
#[no_mangle]
pub unsafe extern "C" fn rust_utf8s_to_utf16s(
    s: *const u8,
    inlen: c_int,
    endian: c_int,
    pwcs: *mut u16,
    maxout: c_int,
) -> c_int {
    let mut s = s;
    let mut inlen = inlen;
    let mut maxout = maxout;
    let mut out: usize = 0;

    // SAFETY (all reads below): s stays within the first `inlen` bytes of the
    // caller's buffer, as `inlen` shrinks by exactly what `s` advances.
    while inlen > 0 && maxout > 0 && unsafe { s.read() } != 0 {
        let b = unsafe { s.read() };
        if b & 0x80 != 0 {
            let mut u = 0u32;
            let size = unsafe { utf8_to_utf32_raw(s, inlen, &mut u) };
            if size < 0 {
                return -EINVAL;
            }
            s = unsafe { s.add(size as usize) };
            // 0 < size <= inlen: cannot wrap.
            inlen = inlen.wrapping_sub(size);

            let u = u64::from(u);
            if u >= PLANE_SIZE {
                if maxout < 2 {
                    break;
                }
                // u >= PLANE_SIZE here.
                let u = u.wrapping_sub(PLANE_SIZE);
                // SAFETY: two units left (maxout >= 2).
                unsafe {
                    pwcs.add(out)
                        .write_unaligned(to_utf16_unit(SURROGATE_PAIR | ((u >> 10) & SURROGATE_BITS), endian));
                    pwcs.add(out.wrapping_add(1)).write_unaligned(to_utf16_unit(
                        SURROGATE_PAIR | SURROGATE_LOW | (u & SURROGATE_BITS),
                        endian,
                    ));
                }
                out = out.wrapping_add(2);
                maxout = maxout.wrapping_sub(2);
            } else {
                // SAFETY: maxout > 0.
                unsafe { pwcs.add(out).write_unaligned(to_utf16_unit(u, endian)) };
                out = out.wrapping_add(1);
                maxout = maxout.wrapping_sub(1);
            }
        } else {
            // SAFETY: maxout > 0.
            unsafe { pwcs.add(out).write_unaligned(to_utf16_unit(u64::from(b), endian)) };
            s = unsafe { s.add(1) };
            out = out.wrapping_add(1);
            inlen = inlen.wrapping_sub(1);
            maxout = maxout.wrapping_sub(1);
        }
    }
    out as c_int
}

/// `utf16s_to_utf8s()`.
///
/// # Safety
/// `pwcs` must point to at least `inlen` readable UTF-16 units and `s` to at
/// least `maxout` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn rust_utf16s_to_utf8s(
    pwcs: *const u16,
    inlen: c_int,
    endian: c_int,
    s: *mut u8,
    maxout: c_int,
) -> c_int {
    let mut inp: usize = 0;
    let mut inlen = inlen;
    let mut maxout = maxout;
    let mut out: usize = 0;

    while inlen > 0 && maxout > 0 {
        // SAFETY: inlen > 0, so unit `inp` is inside the input.
        let mut u = from_utf16_unit(unsafe { pwcs.add(inp).read_unaligned() }, endian);
        if u == 0 {
            break;
        }
        inp = inp.wrapping_add(1);
        inlen = inlen.wrapping_sub(1);
        if u > 0x7f {
            if (u & SURROGATE_MASK) == SURROGATE_PAIR {
                if u & SURROGATE_LOW != 0 {
                    // Ignore character and move on.
                    continue;
                }
                if inlen <= 0 {
                    break;
                }
                // SAFETY: inlen > 0.
                let v = from_utf16_unit(unsafe { pwcs.add(inp).read_unaligned() }, endian);
                if (v & SURROGATE_MASK) != SURROGATE_PAIR || v & SURROGATE_LOW == 0 {
                    // Ignore character and move on.
                    continue;
                }
                // At most 0x10000 + 0xffc00 + 0x3ff: no wrap.
                u = PLANE_SIZE
                    .wrapping_add((u & SURROGATE_BITS) << 10)
                    .wrapping_add(v & SURROGATE_BITS);
                inp = inp.wrapping_add(1);
                inlen = inlen.wrapping_sub(1);
            }
            // SAFETY: `maxout` bytes remain from `out`; u < 2^21 fits u32.
            let size = unsafe { utf32_to_utf8_raw(u as u32, s.add(out), maxout) };
            if size < 0 {
                if size == -EILSEQ {
                    // Ignore character and move on.
                    continue;
                }
                // Stop filling the buffer once a character does not fit.
                break;
            }
            out = out.wrapping_add(size as usize);
            // 0 < size <= maxout: cannot wrap.
            maxout = maxout.wrapping_sub(size);
        } else {
            // SAFETY: maxout > 0.
            unsafe { s.add(out).write(u as u8) };
            out = out.wrapping_add(1);
            maxout = maxout.wrapping_sub(1);
        }
    }
    out as c_int
}
