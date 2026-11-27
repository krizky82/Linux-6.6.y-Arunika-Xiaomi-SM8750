// SPDX-License-Identifier: GPL-2.0-or-later
//! uvcvideo: counting the format and frame descriptors of a video streaming
//! interface.
//!
//! The descriptors counted here are what a USB camera sends. The counts
//! size the allocation that uvc_parse_format() then fills with formats,
//! frames and frame intervals, so they have to follow the descriptors
//! exactly. This is the counting loop of uvc_parse_streaming(), step for
//! step, with the same unsigned wrapping. The unsupported formats it meets
//! are reported back so that uvc_driver.c can print its debug message for
//! each.
//!
//! The C loop relies on the USB core having rejected descriptors with a
//! bLength of 0 (it would never advance past one); this walk stops there.

use core::ffi::c_int;

const USB_DT_CS_INTERFACE: u8 = 0x24;

const UVC_VS_FORMAT_UNCOMPRESSED: u8 = 0x04;
const UVC_VS_FRAME_UNCOMPRESSED: u8 = 0x05;
const UVC_VS_FORMAT_MJPEG: u8 = 0x06;
const UVC_VS_FRAME_MJPEG: u8 = 0x07;
const UVC_VS_FORMAT_MPEG2TS: u8 = 0x0a;
const UVC_VS_FORMAT_DV: u8 = 0x0c;
const UVC_VS_FORMAT_FRAME_BASED: u8 = 0x10;
const UVC_VS_FRAME_FRAME_BASED: u8 = 0x11;
const UVC_VS_FORMAT_STREAM_BASED: u8 = 0x12;

/// Unsupported formats reported for the debug message.
const MAX_UNSUPPORTED: usize = 16;

/// `struct rust_uvc_counts` in uvc_driver.c.
#[repr(C)]
pub struct UvcCounts {
    /// Format descriptors (`nformats`).
    pub nformats: u32,
    /// Frame descriptors (`nframes`).
    pub nframes: u32,
    /// Frame intervals (`nintervals`).
    pub nintervals: u32,
    /// Unsupported formats met; the first [`MAX_UNSUPPORTED`] are in
    /// `unsupported`.
    pub nunsupported: u32,
    /// The unsupported format subtypes.
    pub unsupported: [u8; MAX_UNSUPPORTED],
}

/// The format/frame counting loop of uvc_parse_streaming(), from the first
/// class-specific descriptor after the input header.
///
/// # Safety
/// `buffer` must point to `buflen` bytes (nothing is counted if `buflen` is
/// 2 or less); `out` must be valid and zeroed.
#[no_mangle]
pub unsafe extern "C" fn rust_uvc_count_formats(
    buffer: *const u8,
    buflen: c_int,
    out: *mut UvcCounts,
) {
    // SAFETY: as documented above.
    let out = unsafe { &mut *out };
    if buflen <= 2 || buffer.is_null() {
        return;
    }
    // SAFETY: as documented above.
    let s = unsafe { core::slice::from_raw_parts(buffer, buflen as usize) };

    let mut off = 0usize;
    // C: int _buflen.
    let mut left: i64 = buflen as i64;
    while left > 2 {
        let (blen, ty, sub) = match (s.get(off), s.get(off.wrapping_add(1)), s.get(off.wrapping_add(2))) {
            (Some(&a), Some(&b), Some(&c)) => (a, b, c),
            _ => break,
        };
        if ty != USB_DT_CS_INTERFACE {
            break;
        }

        match sub {
            UVC_VS_FORMAT_UNCOMPRESSED | UVC_VS_FORMAT_MJPEG | UVC_VS_FORMAT_FRAME_BASED => {
                out.nformats = out.nformats.wrapping_add(1);
            }
            UVC_VS_FORMAT_DV => {
                out.nformats = out.nformats.wrapping_add(1);
                out.nframes = out.nframes.wrapping_add(1);
                out.nintervals = out.nintervals.wrapping_add(1);
            }
            UVC_VS_FORMAT_MPEG2TS | UVC_VS_FORMAT_STREAM_BASED => {
                if let Some(e) = out.unsupported.get_mut(out.nunsupported as usize) {
                    *e = sub;
                }
                out.nunsupported = out.nunsupported.wrapping_add(1);
            }
            UVC_VS_FRAME_UNCOMPRESSED | UVC_VS_FRAME_MJPEG => {
                out.nframes = out.nframes.wrapping_add(1);
                if left > 25 {
                    let n = s.get(off.wrapping_add(25)).copied().unwrap_or(0);
                    let n = if n != 0 { n as u32 } else { 3 };
                    out.nintervals = out.nintervals.wrapping_add(n);
                }
            }
            UVC_VS_FRAME_FRAME_BASED => {
                out.nframes = out.nframes.wrapping_add(1);
                if left > 21 {
                    let n = s.get(off.wrapping_add(21)).copied().unwrap_or(0);
                    let n = if n != 0 { n as u32 } else { 3 };
                    out.nintervals = out.nintervals.wrapping_add(n);
                }
            }
            _ => {}
        }

        if blen == 0 {
            break;
        }
        left = left.wrapping_sub(blen as i64);
        off = off.wrapping_add(blen as usize);
    }
}
