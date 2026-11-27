// SPDX-License-Identifier: GPL-2.0-or-later
//! USB audio: finding class descriptors in a device's descriptor data.
//!
//! The descriptors searched here are what a USB audio device sends, the
//! `extra` bytes of its interfaces and endpoints. snd-usb-audio looks up
//! every class-specific descriptor through these two functions, and the
//! pointer returned is then read as that descriptor. They are
//! snd_usb_find_desc() and snd_usb_find_csint_desc() from helper.c, step for
//! step: a descriptor is returned only if its bLength is at least 2 and it
//! lies entirely within the buffer, and `after` is compared by address.

use core::ffi::c_int;

/// `USB_DT_CS_INTERFACE`.
const USB_DT_CS_INTERFACE: u8 = 0x24;

/// snd_usb_find_desc().
///
/// # Safety
/// `descstart` must point to `desclen` bytes (any `desclen <= 0` finds
/// nothing).
#[no_mangle]
pub unsafe extern "C" fn rust_snd_usb_find_desc(
    descstart: *mut u8,
    desclen: c_int,
    after: *const u8,
    dtype: u8,
) -> *mut u8 {
    if desclen <= 0 || descstart.is_null() {
        return core::ptr::null_mut();
    }
    let len = desclen as usize;
    // SAFETY: as documented above.
    let s = unsafe { core::slice::from_raw_parts(descstart as *const u8, len) };
    let base = descstart as usize;
    let after = after as usize;

    let mut off = 0usize;
    while off < len {
        let blen = match s.get(off) {
            Some(&b) => b as usize,
            None => break,
        };
        if blen < 2 {
            return core::ptr::null_mut();
        }
        let next = off + blen;
        if next > len {
            return core::ptr::null_mut();
        }
        let ty = match s.get(off + 1) {
            Some(&t) => t,
            None => return core::ptr::null_mut(),
        };
        if ty == dtype && (after == 0 || base.wrapping_add(off) > after) {
            return descstart.wrapping_add(off);
        }
        off = next;
    }
    core::ptr::null_mut()
}

/// snd_usb_find_csint_desc().
///
/// # Safety
/// As for [`rust_snd_usb_find_desc`].
#[no_mangle]
pub unsafe extern "C" fn rust_snd_usb_find_csint_desc(
    buffer: *mut u8,
    buflen: c_int,
    after: *const u8,
    dsubtype: u8,
) -> *mut u8 {
    let mut p = after;
    loop {
        // SAFETY: as documented above.
        let d = unsafe { rust_snd_usb_find_desc(buffer, buflen, p, USB_DT_CS_INTERFACE) };
        if d.is_null() {
            return core::ptr::null_mut();
        }
        // The descriptor found lies within the buffer and has bLength >= 2.
        // SAFETY: `d` points into the buffer at a descriptor of d[0] bytes.
        let blen = unsafe { *d };
        if blen >= 3 {
            // SAFETY: as above, and d[0] >= 3.
            let sub = unsafe { *d.wrapping_add(2) };
            if sub == dsubtype {
                return d;
            }
        }
        p = d;
    }
}
