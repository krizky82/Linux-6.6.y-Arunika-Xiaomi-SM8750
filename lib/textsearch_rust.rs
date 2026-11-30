// SPDX-License-Identifier: GPL-2.0-only
//! Text search: the Boyer-Moore (ts_bm.c) and Knuth-Morris-Pratt (ts_kmp.c)
//! algorithms.
//!
//! The text searched is packet data: xt_string (`iptables -m string`) and
//! the Amanda connection tracker search packets with these, and the pattern
//! comes from the rule. The C files keep the textsearch plumbing: fetching
//! each block of text is an indirect call (conf->get_next_block), which
//! would trap under kCFI if made from Rust, so C loops over the blocks and
//! calls in here once per block. Boyer-Moore carries nothing from one block
//! to the next; KMP carries its match state `q`.
//!
//! Case folding is the kernel's toupper()/tolower(), which follow the
//! Latin-1 classes of lib/ctype.c, not just ASCII. The algorithms are the C
//! ones step for step, including the int arithmetic of the BM shifts; every
//! table and text access is bounds checked.

/// `TS_IGNORECASE`.
const TS_IGNORECASE: i32 = 2;
/// `ASIZE` in ts_bm.c.
const ASIZE: usize = 256;
/// `UINT_MAX`: no match in this block.
const NO_MATCH: u32 = u32::MAX;

/// A slice from a C pointer and length; null or zero length gives an empty
/// slice (core::slice::from_raw_parts needs a non-null pointer even for 0).
///
/// # Safety
/// Unless null or `len` is 0, `p` must point to `len` readable elements.
unsafe fn c_slice<'a, T>(p: *const T, len: usize) -> &'a [T] {
    if p.is_null() || len == 0 {
        &[]
    } else {
        // SAFETY: as documented above.
        unsafe { core::slice::from_raw_parts(p, len) }
    }
}

/// As c_slice(), writable.
///
/// # Safety
/// Unless null or `len` is 0, `p` must point to `len` writable elements
/// not aliased elsewhere for the slice's lifetime.
unsafe fn c_slice_mut<'a, T>(p: *mut T, len: usize) -> &'a mut [T] {
    if p.is_null() || len == 0 {
        &mut []
    } else {
        // SAFETY: as documented above.
        unsafe { core::slice::from_raw_parts_mut(p, len) }
    }
}

/// isupper() from lib/ctype.c: `_U`.
#[inline]
fn is_upper(c: u8) -> bool {
    matches!(c, 65..=90 | 192..=214 | 216..=222)
}

/// islower() from lib/ctype.c: `_L`.
#[inline]
fn is_lower(c: u8) -> bool {
    matches!(c, 97..=122 | 223..=246 | 248..=255)
}

/// The kernel's toupper().
#[inline]
fn toupper(c: u8) -> u8 {
    if is_lower(c) {
        c.wrapping_sub(32)
    } else {
        c
    }
}

/// The kernel's tolower().
#[inline]
fn tolower(c: u8) -> u8 {
    if is_upper(c) {
        c.wrapping_add(32)
    } else {
        c
    }
}

#[inline]
fn get(s: &[u8], i: i64) -> u8 {
    if i < 0 {
        return 0;
    }
    s.get(i as usize).copied().unwrap_or(0)
}

/// subpattern() from ts_bm.c.
fn subpattern(pattern: &[u8], i: i64, j: i64, mut g: i64) -> bool {
    let mut x = i.wrapping_add(g).wrapping_sub(1);
    let mut y = j.wrapping_add(g).wrapping_sub(1);
    loop {
        let a = get(pattern, x);
        let b = get(pattern, y);
        x = x.wrapping_sub(1);
        y = y.wrapping_sub(1);
        if a != b {
            return false;
        }
        if y < 0 {
            return true;
        }
        g = g.wrapping_sub(1);
        if g == 0 {
            return get(pattern, i.wrapping_sub(1)) != get(pattern, j.wrapping_sub(1));
        }
    }
}

/// compute_prefix_tbl() from ts_bm.c, for the pattern as stored (already
/// upper-cased when `TS_IGNORECASE`).
///
/// # Safety
/// `pattern` must point to `patlen` bytes, `bad_shift` to 256 and
/// `good_shift` to `patlen` unsigned ints; `patlen` must not be 0.
#[no_mangle]
pub unsafe extern "C" fn rust_bm_prefix_tbl(
    pattern: *const u8,
    patlen: u32,
    bad_shift: *mut u32,
    good_shift: *mut u32,
    flags: i32,
) {
    if patlen == 0 {
        return;
    }
    // SAFETY: as documented above.
    let pattern = unsafe { c_slice(pattern, patlen as usize) };
    // SAFETY: as documented above.
    let bad = unsafe { c_slice_mut(bad_shift, ASIZE) };
    // SAFETY: as documented above.
    let good = unsafe { c_slice_mut(good_shift, patlen as usize) };

    for b in bad.iter_mut() {
        *b = patlen;
    }
    for i in 0..patlen.wrapping_sub(1) as usize {
        let p = match pattern.get(i) {
            Some(&p) => p,
            None => break,
        };
        let v = patlen.wrapping_sub(1).wrapping_sub(i as u32);
        if let Some(b) = bad.get_mut(p as usize) {
            *b = v;
        }
        if flags & TS_IGNORECASE != 0 {
            if let Some(b) = bad.get_mut(tolower(p) as usize) {
                *b = v;
            }
        }
    }

    if let Some(g0) = good.get_mut(0) {
        *g0 = 1;
    }
    for g in good.iter_mut().skip(1) {
        *g = patlen;
    }
    let mut i = (patlen as i64).wrapping_sub(1);
    let mut g: i64 = 1;
    while i > 0 {
        let mut j = i.wrapping_sub(1);
        while j >= 1i64.wrapping_sub(g) {
            if subpattern(pattern, i, j, g) {
                if let Some(e) = good.get_mut(g as usize) {
                    *e = (patlen as i64).wrapping_sub(j).wrapping_sub(g) as u32;
                }
                break;
            }
            j = j.wrapping_sub(1);
        }
        g = g.wrapping_add(1);
        i = i.wrapping_sub(1);
    }
}

/// One block of bm_find(): the offset of the match in `text`, or `UINT_MAX`.
///
/// # Safety
/// As for [`rust_bm_prefix_tbl`], and `text` must point to `text_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn rust_bm_find_block(
    pattern: *const u8,
    patlen: u32,
    bad_shift: *const u32,
    good_shift: *const u32,
    text: *const u8,
    text_len: u32,
    icase: u8,
) -> u32 {
    if patlen == 0 {
        return NO_MATCH;
    }
    // SAFETY: as documented above.
    let pattern = unsafe { c_slice(pattern, patlen as usize) };
    // SAFETY: as documented above.
    let bad = unsafe { c_slice(bad_shift, ASIZE) };
    // SAFETY: as documented above.
    let good = unsafe { c_slice(good_shift, patlen as usize) };
    // SAFETY: as documented above.
    let text = unsafe { c_slice(text, text_len as usize) };

    let plast = (patlen as i64).wrapping_sub(1);
    // C: int shift, compared with the unsigned text_len.
    let mut shift: i32 = (patlen as i32).wrapping_sub(1);
    while (shift as u32) < text_len {
        let s = shift as i64;
        // matchpat(&pattern[patlen - 1], patlen, &text[shift], icase)
        let mut i: u32 = 0;
        while i < patlen {
            let mut t = get(text, s.wrapping_sub(i as i64));
            if icase != 0 {
                t = toupper(t);
            }
            if t != get(pattern, plast.wrapping_sub(i as i64)) {
                break;
            }
            i = i.wrapping_add(1);
        }
        if i == patlen {
            return s.wrapping_sub(plast) as u32;
        }

        let bs = bad.get(get(text, s.wrapping_sub(i as i64)) as usize).copied().unwrap_or(0) as i32;
        let gs = good.get(i as usize).copied().unwrap_or(0) as i32;
        // max_t(int, shift - i + bs, shift + good_shift[i])
        let a = shift.wrapping_sub(i as i32).wrapping_add(bs);
        let b = shift.wrapping_add(gs);
        shift = if a > b { a } else { b };
    }
    NO_MATCH
}

/// compute_prefix_tbl() from ts_kmp.c, for the pattern as given (folding
/// case in the comparisons when `TS_IGNORECASE`). `prefix_tbl[0]` is left
/// as it is.
///
/// # Safety
/// `pattern` must point to `len` bytes and `prefix_tbl` to `len` unsigned
/// ints.
#[no_mangle]
pub unsafe extern "C" fn rust_kmp_prefix_tbl(
    pattern: *const u8,
    len: u32,
    prefix_tbl: *mut u32,
    flags: i32,
) {
    // SAFETY: as documented above.
    let pattern = unsafe { c_slice(pattern, len as usize) };
    // SAFETY: as documented above.
    let tbl = unsafe { c_slice_mut(prefix_tbl, len as usize) };
    let icase = flags & TS_IGNORECASE != 0;
    let c = |i: u32| {
        let v = pattern.get(i as usize).copied().unwrap_or(0);
        if icase {
            toupper(v)
        } else {
            v
        }
    };

    let mut k: u32 = 0;
    let mut q: u32 = 1;
    while q < len {
        while k > 0 && c(k) != c(q) {
            k = tbl.get(k.wrapping_sub(1) as usize).copied().unwrap_or(0);
        }
        if c(k) == c(q) {
            k = k.wrapping_add(1);
        }
        if let Some(e) = tbl.get_mut(q as usize) {
            *e = k;
        }
        q = q.wrapping_add(1);
    }
}

/// One block of kmp_find(): `i` for a match ending at `text[i]`, or
/// `UINT_MAX`; `*q` carries the match state between blocks.
///
/// # Safety
/// `pattern` (as stored, upper-cased when `icase`) must point to
/// `pattern_len` bytes, `prefix_tbl` to `pattern_len` unsigned ints and
/// `text` to `text_len` bytes; `q` must be valid.
#[no_mangle]
pub unsafe extern "C" fn rust_kmp_find_block(
    pattern: *const u8,
    pattern_len: u32,
    prefix_tbl: *const u32,
    text: *const u8,
    text_len: u32,
    icase: i32,
    q: *mut u32,
) -> u32 {
    // SAFETY: as documented above.
    let pattern = unsafe { c_slice(pattern, pattern_len as usize) };
    // SAFETY: as documented above.
    let tbl = unsafe { c_slice(prefix_tbl, pattern_len as usize) };
    // SAFETY: as documented above.
    let text = unsafe { c_slice(text, text_len as usize) };
    // SAFETY: as documented above.
    let q = unsafe { &mut *q };

    let p = |i: u32| pattern.get(i as usize).copied().unwrap_or(0);
    for (i, &t) in text.iter().enumerate() {
        let t = if icase != 0 { toupper(t) } else { t };
        while *q > 0 && p(*q) != t {
            *q = tbl.get((*q).wrapping_sub(1) as usize).copied().unwrap_or(0);
        }
        if p(*q) == t {
            *q = (*q).wrapping_add(1);
        }
        if *q == pattern_len {
            // the 0-based index of the last matched byte: always below
            // text_len <= UINT_MAX, so it cannot collide with NO_MATCH
            // (i + 1 did, for a match ending at offset UINT_MAX - 1)
            return i as u32;
        }
    }
    NO_MATCH
}
