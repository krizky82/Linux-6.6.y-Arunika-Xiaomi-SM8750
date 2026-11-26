// SPDX-License-Identifier: GPL-2.0-only
//! exFAT: the arithmetic done on values taken from the medium.
//!
//! The checksum that guards every directory entry and the boot region, the
//! trailing-dot trimming done on names before they are hashed, and the state
//! machine that decodes the upcase table all read data the filesystem does not
//! control. They live here so that the bounds and the wrapping are checked by
//! construction; the buffer handling and the I/O stay in the C files.

use core::ffi::{c_int, c_uint};

/// The upcase table covers the BMP.
pub const UTBL_INDEX_LIMIT: u32 = 0xFFFF;

/// The bytes the boot sector checksum skips: the volume flags and the
/// percent-in-use, which change as the filesystem is used.
const BOOT_SECTOR_SKIP: [usize; 3] = [106, 107, 112];

/// The rotating checksum exFAT uses for directory entries, the upcase table
/// and the boot region.
///
/// Each byte is added to the checksum rotated right by one bit, which is the
/// `(chksum << 31) | (chksum >> 1)` of the C version expressed as a rotation.
/// `boot_sector` selects the variant that skips the fields that are expected
/// to change.
///
/// # Safety
/// `data` must point to at least `len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn rust_exfat_calc_chksum32(
    data: *const u8,
    len: c_int,
    chksum: u32,
    boot_sector: bool,
) -> u32 {
    if len <= 0 || data.is_null() {
        return chksum;
    }

    let bytes = unsafe { core::slice::from_raw_parts(data, len as usize) };
    let mut sum = chksum;

    // A manual index: enumerate()'s counter is overflow-checked and would
    // link a panic path, although it cannot exceed bytes.len().
    let mut i: usize = 0;
    for &byte in bytes {
        if !(boot_sector && BOOT_SECTOR_SKIP.contains(&i)) {
            sum = sum.rotate_right(1).wrapping_add(byte as u32);
        }
        i = i.wrapping_add(1);
    }

    sum
}

/// Length of a name once trailing dots are dropped.
///
/// exFAT stores names with their dots, but lookups ignore trailing ones, so
/// both sides of a comparison have to be trimmed the same way.
///
/// # Safety
/// `name` must point to at least `len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn rust_exfat_striptail_len(
    len: c_uint,
    name: *const u8,
    keep_last_dots: bool,
) -> c_uint {
    if keep_last_dots || len == 0 || name.is_null() {
        return len;
    }

    let bytes = unsafe { core::slice::from_raw_parts(name, len as usize) };
    let mut trimmed = len;

    // trimmed <= len == bytes.len(), so get() always succeeds here.
    while trimmed > 0 && bytes.get(trimmed.wrapping_sub(1) as usize) == Some(&b'.') {
        trimmed = trimmed.wrapping_sub(1);
    }

    trimmed
}

/// Where the upcase table decoder stands between sectors.
#[repr(C)]
pub struct RustUpcaseState {
    /// The code point being filled in.
    pub index: u32,
    /// Set after a 0xFFFF marker, which skips the next delta.
    pub skip: bool,
    /// Bytes of the sector that were consumed.
    pub consumed: u32,
}

/// Decode one sector of the upcase table.
///
/// The table is stored run-length encoded: a value equal to the index it
/// would have is implicit, 0xFFFF introduces a jump of the amount in the
/// following value, and anything else is an explicit mapping. Decoding stops
/// as soon as the table is complete, and the caller only checksums the bytes
/// that were consumed, so the consumed count comes back here.
///
/// # Safety
/// `src` must point to `byte_len` readable bytes and `table` to at least
/// `table_len` writable entries.
#[no_mangle]
pub unsafe extern "C" fn rust_exfat_upcase_feed(
    src: *const u8,
    byte_len: u32,
    table: *mut u16,
    table_len: u32,
    index: u32,
    skip: bool,
) -> RustUpcaseState {
    let mut index = index;
    let mut skip = skip;
    let mut consumed = 0u32;

    if src.is_null() || table.is_null() {
        return RustUpcaseState { index, skip, consumed };
    }

    let src = unsafe { core::slice::from_raw_parts(src, byte_len as usize) };
    let table = unsafe { core::slice::from_raw_parts_mut(table, table_len as usize) };

    // consumed <= byte_len throughout, so the subtraction cannot wrap.
    while byte_len.wrapping_sub(consumed) >= 2 && index <= UTBL_INDEX_LIMIT {
        let off = consumed as usize;
        let (Some(&lo), Some(&hi)) = (src.get(off), src.get(off.wrapping_add(1))) else {
            break;
        };
        let uni = u16::from_le_bytes([lo, hi]);

        if skip {
            index = index.saturating_add(uni as u32);
            skip = false;
        } else if uni as u32 == index {
            // index <= UTBL_INDEX_LIMIT here.
            index = index.wrapping_add(1);
        } else if uni == 0xFFFF {
            skip = true;
        } else {
            if let Some(slot) = table.get_mut(index as usize) {
                *slot = uni;
            }
            // index <= UTBL_INDEX_LIMIT here.
            index = index.wrapping_add(1);
        }

        consumed = consumed.wrapping_add(2);
    }

    RustUpcaseState { index, skip, consumed }
}

// Directory entry classification, from the type byte on the medium.

/// `TYPE_*` values from exfat_fs.h.
mod entry_type {
    pub(super) const UNUSED: u32 = 0x0000;
    pub(super) const DELETED: u32 = 0x0001;
    pub(super) const INVALID: u32 = 0x0002;
    pub(super) const CRITICAL_PRI: u32 = 0x0100;
    pub(super) const BITMAP: u32 = 0x0101;
    pub(super) const UPCASE: u32 = 0x0102;
    pub(super) const VOLUME: u32 = 0x0103;
    pub(super) const DIR: u32 = 0x0104;
    pub(super) const FILE: u32 = 0x011F;
    pub(super) const CRITICAL_SEC: u32 = 0x0200;
    pub(super) const STREAM: u32 = 0x0201;
    pub(super) const EXTEND: u32 = 0x0202;
    pub(super) const ACL: u32 = 0x0203;
    pub(super) const BENIGN_PRI: u32 = 0x0400;
    pub(super) const GUID: u32 = 0x0401;
    pub(super) const PADDING: u32 = 0x0402;
    pub(super) const ACLTAB: u32 = 0x0403;
    pub(super) const BENIGN_SEC: u32 = 0x0800;
    pub(super) const VENDOR_EXT: u32 = 0x0801;
    pub(super) const VENDOR_ALLOC: u32 = 0x0802;
}

/// `EXFAT_ATTR_SUBDIR` from exfat_raw.h.
const EXFAT_ATTR_SUBDIR: u16 = 0x0010;

/// `exfat_get_entry_type()`: what kind of entry a raw type byte describes.
///
/// `attr` is the file entry's attribute field; it only matters for
/// `EXFAT_FILE` (0x85), where it tells a directory from a file.
#[no_mangle]
pub extern "C" fn rust_exfat_get_entry_type(raw: u8, attr: u16) -> c_uint {
    use entry_type::*;

    match raw {
        0x00 => UNUSED,
        0x01..=0x7f => DELETED,
        0x80 => INVALID,
        0x81 => BITMAP,
        0x82 => UPCASE,
        0x83 => VOLUME,
        0x85 if attr & EXFAT_ATTR_SUBDIR != 0 => DIR,
        0x85 => FILE,
        0x84..=0x9f => CRITICAL_PRI,
        0xa0 => GUID,
        0xa1 => PADDING,
        0xa2 => ACLTAB,
        0xa3..=0xbf => BENIGN_PRI,
        0xc0 => STREAM,
        0xc1 => EXTEND,
        0xc2 => ACL,
        0xc3..=0xdf => CRITICAL_SEC,
        0xe0 => VENDOR_EXT,
        0xe1 => VENDOR_ALLOC,
        _ => BENIGN_SEC,
    }
}

/// `enum exfat_validate_dentry_mode` values from dir.c.
const ES_MODE_GET_FILE_ENTRY: c_uint = 0;
/// See [`ES_MODE_GET_FILE_ENTRY`].
const ES_MODE_GET_STRM_ENTRY: c_uint = 1;
/// See [`ES_MODE_GET_FILE_ENTRY`].
const ES_MODE_GET_NAME_ENTRY: c_uint = 2;
/// See [`ES_MODE_GET_FILE_ENTRY`].
const ES_MODE_GET_BENIGN_SEC_ENTRY: c_uint = 4;

/// `exfat_validate_entry()`: check that an entry may follow the previous ones
/// of an entry set (file, stream, names, then benign secondaries), and
/// advance `mode`. Returns false for an entry that breaks the order; `mode`
/// is then left as it was, like the C version does.
///
/// # Safety
/// `mode` must be valid for reads and writes.
#[no_mangle]
pub unsafe extern "C" fn rust_exfat_validate_entry(ty: c_uint, mode: *mut c_uint) -> bool {
    use entry_type::*;

    if ty == UNUSED || ty == DELETED {
        return false;
    }
    // SAFETY: the caller passes a valid pointer.
    let m = unsafe { &mut *mode };
    match *m {
        ES_MODE_GET_FILE_ENTRY => {
            if ty != STREAM {
                return false;
            }
            *m = ES_MODE_GET_STRM_ENTRY;
        }
        ES_MODE_GET_STRM_ENTRY => {
            if ty != EXTEND {
                return false;
            }
            *m = ES_MODE_GET_NAME_ENTRY;
        }
        ES_MODE_GET_NAME_ENTRY => {
            if ty & BENIGN_SEC != 0 {
                *m = ES_MODE_GET_BENIGN_SEC_ENTRY;
            } else if ty != EXTEND {
                return false;
            }
        }
        // Assume an unrecognized benign secondary entry.
        ES_MODE_GET_BENIGN_SEC_ENTRY => {
            if ty & BENIGN_SEC == 0 {
                return false;
            }
        }
        _ => return false,
    }
    true
}
