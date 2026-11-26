// SPDX-License-Identifier: GPL-2.0-only
//! FAT: validation of the boot sector, and the on-disk layout derived from it.
//!
//! The BIOS parameter block comes straight from the medium (SD cards, USB
//! sticks, disk images), so every field is untrusted. inode.c keeps reading
//! the fields and printing the messages; the checks and the layout arithmetic
//! are here, with the same order and results as the C code.

use core::ffi::c_ulong;

/// Why `fat_read_bpb()` rejects a boot sector. The C caller prints the
/// matching message.
#[repr(C)]
pub enum RustFatBpbError {
    /// The BPB looks like a FAT filesystem.
    None = 0,
    /// `fat_reserved == 0`.
    Reserved = 1,
    /// `fat_fats == 0`.
    Fats = 2,
    /// The media descriptor is not one `fat_valid_media()` accepts.
    Media = 3,
    /// The logical sector size is not a power of two in 512..=4096.
    SectorSize = 4,
    /// Sectors per cluster is not a power of two.
    SecPerClus = 5,
    /// Neither the FAT12/16 nor the FAT32 FAT length is set.
    FatLength = 6,
}

/// Why `fat_fill_super()` rejects the derived layout.
#[repr(C)]
pub enum RustFatLayoutError {
    /// The layout fits inside the volume.
    None = 0,
    /// `fat_start + fats * fat_length + rootdir_sectors` does not fit in 32 bits.
    Overflow = 1,
    /// The data area starts beyond the last sector of the volume.
    BeyondVolume = 2,
}

/// `is_power_of_2()`.
fn is_power_of_2(n: u32) -> bool {
    n != 0 && n & (n - 1) == 0
}

/// `fat_valid_media()` from msdos_fs.h.
fn fat_valid_media(media: u8) -> bool {
    media >= 0xf8 || media == 0xf0
}

/// The checks at the end of `fat_read_bpb()`, in the same order.
#[no_mangle]
pub extern "C" fn rust_fat_check_bpb(
    reserved: u16,
    fats: u8,
    media: u8,
    sector_size: u16,
    sec_per_clus: u8,
    fat_length: u16,
    fat32_length: u32,
) -> RustFatBpbError {
    if reserved == 0 {
        return RustFatBpbError::Reserved;
    }
    if fats == 0 {
        return RustFatBpbError::Fats;
    }
    if !fat_valid_media(media) {
        return RustFatBpbError::Media;
    }
    let ss = u32::from(sector_size);
    if !is_power_of_2(ss) || !(512..=4096).contains(&ss) {
        return RustFatBpbError::SectorSize;
    }
    if !is_power_of_2(u32::from(sec_per_clus)) {
        return RustFatBpbError::SecPerClus;
    }
    if fat_length == 0 && fat32_length == 0 {
        return RustFatBpbError::FatLength;
    }
    RustFatBpbError::None
}

/// Where the root directory and the data area start.
///
/// This is the `check_mul_overflow()`/`check_add_overflow()` chain in
/// `fat_fill_super()`: the true value of each step has to fit in a `u32`.
/// `data_start` is also written for [`RustFatLayoutError::BeyondVolume`], so
/// the caller can print it.
///
/// # Safety
/// `dir_start` and `data_start` must be valid for writes.
#[no_mangle]
pub unsafe extern "C" fn rust_fat_data_layout(
    fats: u8,
    fat_length: c_ulong,
    fat_start: u16,
    rootdir_sectors: u32,
    total_sectors: u32,
    dir_start: *mut u32,
    data_start: *mut u32,
) -> RustFatLayoutError {
    let fat_area = u64::from(fats)
        .checked_mul(fat_length as u64)
        .and_then(|v| u32::try_from(v).ok());
    let dir = fat_area.and_then(|v| u32::from(fat_start).checked_add(v));
    let data = dir.and_then(|v| v.checked_add(rootdir_sectors));

    let (Some(dir), Some(data)) = (dir, data) else {
        return RustFatLayoutError::Overflow;
    };

    // SAFETY: the caller passes valid pointers.
    unsafe {
        dir_start.write(dir);
        data_start.write(data);
    }

    if total_sectors < data {
        return RustFatLayoutError::BeyondVolume;
    }
    RustFatLayoutError::None
}
