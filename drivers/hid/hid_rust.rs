// SPDX-License-Identifier: GPL-2.0-only
//! HID: splitting a report descriptor into items.
//!
//! The report descriptor is sent by the device itself (USB, Bluetooth, I2C,
//! uhid from userspace), so its bytes are untrusted. hid-core.c keeps the
//! parser state machines; this decodes one item header and its data, with
//! every read checked against the end of the descriptor, exactly as
//! `fetch_item()` does.

use core::ffi::{c_long, c_uint};

/// `HID_ITEM_FORMAT_SHORT`.
const HID_ITEM_FORMAT_SHORT: c_uint = 0;
/// `HID_ITEM_FORMAT_LONG`.
const HID_ITEM_FORMAT_LONG: c_uint = 1;
/// `HID_ITEM_TAG_LONG`.
const HID_ITEM_TAG_LONG: u8 = 15;

/// One decoded item. The C caller copies it into `struct hid_item`.
#[repr(C)]
pub struct RustHidItem {
    /// `HID_ITEM_FORMAT_SHORT` or `HID_ITEM_FORMAT_LONG`.
    pub format: c_uint,
    /// Data size in bytes (0, 1, 2 or 4 for short items).
    pub size: u8,
    /// Item type (main, global, local, reserved).
    pub type_: u8,
    /// Item tag.
    pub tag: u8,
    /// Short item data, zero-extended (unused for long items).
    pub data: u32,
    /// Offset of the long item data from the start of the item.
    pub data_offset: u32,
}

/// `fetch_item()`: decode the item at `start`.
///
/// Returns the number of bytes the item takes, or -1 where `fetch_item()`
/// returns NULL (the item does not fit in the `len` bytes left).
///
/// # Safety
/// `start` must point to at least `len` readable bytes (when `len > 0`), and
/// `item` must be valid for a write.
#[no_mangle]
pub unsafe extern "C" fn rust_hid_fetch_item(
    start: *const u8,
    len: c_long,
    item: *mut RustHidItem,
) -> c_long {
    if len <= 0 {
        return -1;
    }
    // SAFETY: the caller guarantees `len` readable bytes.
    let buf = unsafe { core::slice::from_raw_parts(start, len as usize) };

    let b = buf[0];
    let rest = &buf[1..];
    let mut it = RustHidItem {
        format: HID_ITEM_FORMAT_SHORT,
        size: 0,
        type_: (b >> 2) & 3,
        tag: (b >> 4) & 15,
        data: 0,
        data_offset: 0,
    };

    let used: usize = if it.tag == HID_ITEM_TAG_LONG {
        it.format = HID_ITEM_FORMAT_LONG;
        let [size, tag, ..] = *rest else {
            return -1;
        };
        it.size = size;
        it.tag = tag;
        if rest.len() - 2 < usize::from(size) {
            return -1;
        }
        it.data_offset = 3;
        3 + usize::from(size)
    } else {
        match b & 3 {
            0 => 1,
            1 => {
                let Some(&d) = rest.first() else {
                    return -1;
                };
                it.size = 1;
                it.data = u32::from(d);
                2
            }
            2 => {
                let [d0, d1, ..] = *rest else {
                    return -1;
                };
                it.size = 2;
                it.data = u32::from(u16::from_le_bytes([d0, d1]));
                3
            }
            _ => {
                // Size code 3 means 4 bytes.
                it.size = 4;
                let [d0, d1, d2, d3, ..] = *rest else {
                    return -1;
                };
                it.data = u32::from_le_bytes([d0, d1, d2, d3]);
                5
            }
        }
    };

    // SAFETY: the caller passes a valid pointer.
    unsafe { item.write(it) };
    used as c_long
}
