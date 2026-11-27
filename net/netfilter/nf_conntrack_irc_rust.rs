// SPDX-License-Identifier: GPL-2.0-or-later
//! nf_conntrack_irc: parsing of DCC commands.
//!
//! The data parsed here is the payload of an IRC connection, from the
//! network: after "\1DCC SEND " and friends comes "<ip> <port>", and the
//! connection tracker opens an expectation for that address.
//!
//! nf_conntrack_irc.c calls [`rust_irc_parse_dcc`] instead of its
//! parse_dcc(). It is parse_dcc() step for step, simple_strtoul() included
//! (base 10, no prefix, wrapping on overflow, then truncated to the 32-bit
//! address and the 16-bit port). C relies on the caller having checked the
//! minimum length and on the newline it finds before the numbers; here every
//! read is bounds checked as well.

use core::ffi::c_int;

/// simple_strtoul(s, &end, 10) from `pos`: the value (mod 2^64) and the end.
fn strtoul10(data: &[u8], mut pos: usize) -> (u64, usize) {
    let mut v: u64 = 0;
    while let Some(&c) = data.get(pos) {
        if !c.is_ascii_digit() {
            break;
        }
        v = v.wrapping_mul(10).wrapping_add(c.wrapping_sub(b'0') as u64);
        pos = pos.wrapping_add(1);
    }
    (v, pos)
}

/// parse_dcc(): 0 on success, -1 on error.
///
/// `data` holds the `len` bytes from the C `data` pointer to `data_end`.
/// On success `*ip` is the address before cpu_to_be32(), `*port` the port,
/// and `*beg`/`*end` the offsets of `ad_beg_p`/`ad_end_p` from `data`.
///
/// # Safety
/// `data` must point to `len` bytes; the out pointers must be valid.
#[no_mangle]
pub unsafe extern "C" fn rust_irc_parse_dcc(
    data: *const u8,
    len: usize,
    ip: *mut u32,
    port: *mut u16,
    beg: *mut usize,
    end: *mut usize,
) -> c_int {
    // SAFETY: as documented above.
    let d = unsafe { core::slice::from_raw_parts(data, len) };
    // SAFETY: as documented above.
    let (ip, port, beg, end) = unsafe { (&mut *ip, &mut *port, &mut *beg, &mut *end) };

    // At least 12: "AAAAAAAA P\1\n". C: while (*data++ != ' ')
    //     if (data > data_end - 12) return -1;
    let mut p = 0usize;
    loop {
        let c = match d.get(p) {
            Some(&c) => c,
            None => return -1,
        };
        p = p.wrapping_add(1);
        if c == b' ' {
            break;
        }
        if p.wrapping_add(12) > len {
            return -1;
        }
    }

    // A newline must follow within the packet: simple_strtoul() parses up to
    // the first invalid character.
    let mut t = p;
    while t < len {
        if d.get(t) == Some(&b'\n') {
            break;
        }
        t = t.wrapping_add(1);
    }
    if t >= len || d.get(t) != Some(&b'\n') {
        return -1;
    }

    *beg = p;
    let (v, q) = strtoul10(d, p);
    *ip = v as u32;
    p = q;

    // Skip blanks between ip and port.
    while d.get(p) == Some(&b' ') {
        if p >= len {
            return -1;
        }
        p = p.wrapping_add(1);
    }

    let (v, q) = strtoul10(d, p);
    *port = v as u16;
    *end = q;
    0
}
