// SPDX-License-Identifier: GPL-2.0-only
//! USB core: walking the descriptors of a configuration.
//!
//! The configuration descriptor and everything after it comes from the
//! device, so it is untrusted. config.c validates the descriptor headers once
//! (usb_parse_configuration()) and later looks for interface and endpoint
//! descriptors with `find_next_descriptor()`; that search is here.
//!
//! On a validated buffer the result is exactly the C one. Where C depends on
//! that validation having happened - it would loop forever on a zero
//! bLength, and read past `size` with a single byte left - this stays inside
//! the buffer and always terminates.

use core::ffi::c_int;

/// `find_next_descriptor()`: skip descriptors until one of type `dt1` or
/// `dt2` starts. Returns the number of bytes skipped and stores the number of
/// descriptors skipped in `num_skipped` (if not null).
///
/// # Safety
/// `buffer` must point to at least `size` readable bytes, and `num_skipped`
/// must be null or valid for a write.
#[no_mangle]
pub unsafe extern "C" fn rust_usb_find_next_descriptor(
    buffer: *const u8,
    size: c_int,
    dt1: c_int,
    dt2: c_int,
    num_skipped: *mut c_int,
) -> c_int {
    let len = if size > 0 && !buffer.is_null() { size as usize } else { 0 };
    let buf: &[u8] = if len == 0 {
        &[]
    } else {
        // SAFETY: the caller guarantees `size` readable bytes.
        unsafe { core::slice::from_raw_parts(buffer, len) }
    };

    // `pos` can pass `len` (a descriptor longer than what is left), exactly
    // like the C pointer; nothing is read past `len`.
    let mut pos: usize = 0;
    let mut n: c_int = 0;

    while pos < len {
        let Some(&blen) = buf.get(pos) else {
            break;
        };
        match buf.get(pos.wrapping_add(1)) {
            Some(&ty) => {
                let ty = c_int::from(ty);
                if ty == dt1 || ty == dt2 {
                    break;
                }
            }
            // One byte left: C would read the type from beyond `size`. Treat
            // it as a header that does not match.
            None => {}
        }
        if blen == 0 {
            // C would never advance. Consume the rest instead.
            pos = len;
            break;
        }
        pos = pos.wrapping_add(usize::from(blen));
        n = n.wrapping_add(1);
    }

    if !num_skipped.is_null() {
        // SAFETY: checked for null; the caller passes a valid pointer.
        unsafe { num_skipped.write(n) };
    }
    // pos <= size + 255, which fits: size is the length of a configuration
    // descriptor (at most 64 KiB).
    pos as c_int
}
