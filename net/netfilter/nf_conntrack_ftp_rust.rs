// SPDX-License-Identifier: GPL-2.0-only
//! nf_conntrack_ftp: parsing of FTP control commands.
//!
//! The data parsed here is the payload of an FTP control connection, from the
//! network: `PORT` and `EPRT` commands from the client, `227` (PASV) and
//! `229` (EPSV) replies from the server. The connection tracker opens an
//! expectation for the address and port found.
//!
//! nf_conntrack_ftp.c keeps the search table and calls in here instead of
//! its find_pattern(). The number parser is chosen by [`GETNUM_RFC959`] and
//! friends instead of a function pointer (an indirect call from Rust would
//! trap under kCFI). IPv6 addresses for `EPRT |2|` are parsed by a direct
//! call to in6_pton().
//!
//! The parsers are the ones in nf_conntrack_ftp.c, step for step, including
//! their wrapping arithmetic and which fields of the command they write; the
//! fields are returned in [`FtpCmd`] and written by C. Every read is bounds
//! checked.

use core::ffi::{c_char, c_int};

/// try_rfc959().
pub const GETNUM_RFC959: c_int = 0;
/// try_eprt().
pub const GETNUM_EPRT: c_int = 1;
/// try_rfc1123().
pub const GETNUM_RFC1123: c_int = 2;
/// try_epsv_response().
pub const GETNUM_EPSV: c_int = 3;

/// `PF_INET`.
const PF_INET: u16 = 2;
/// `PF_INET6`.
const PF_INET6: u16 = 10;

/// The parts of `struct nf_conntrack_man` the parsers write, in host order.
/// `struct rust_ftp_cmd` in nf_conntrack_ftp.c.
#[repr(C)]
pub struct FtpCmd {
    /// `cmd->u3.ip` before htonl(), valid if `set_ip`.
    pub ip: u32,
    /// `cmd->u3.ip6`, valid if `set_ip6`.
    pub ip6: [u8; 16],
    /// `cmd->u.tcp.port` before htons(), valid if `set_port`.
    pub port: u16,
    /// `ip` was written.
    pub set_ip: u8,
    /// `ip6` was written.
    pub set_ip6: u8,
    /// `port` was written.
    pub set_port: u8,
}

extern "C" {
    fn in6_pton(
        src: *const c_char,
        srclen: c_int,
        dst: *mut u8,
        delim: c_int,
        end: *mut *const c_char,
    ) -> c_int;
}

#[inline]
fn is_digit(c: u8) -> bool {
    c.is_ascii_digit()
}

/// The kernel's tolower() for the ASCII letters; the patterns compared
/// against are ASCII, so other bytes never compare equal either way.
#[inline]
fn lower(c: u8) -> u8 {
    c.to_ascii_lowercase()
}

/// strncasecmp(a, b, n) == 0, with C's NUL handling: comparison stops at a
/// NUL in either string.
fn strncasecmp_eq(a: &[u8], b: &[u8], n: usize) -> bool {
    let mut i = 0;
    while i < n {
        let c1 = a.get(i).copied().unwrap_or(0);
        let c2 = b.get(i).copied().unwrap_or(0);
        if c1 == 0 || c2 == 0 {
            return c1 == c2;
        }
        if c1 != c2 && lower(c1) != lower(c2) {
            return false;
        }
        i = i.wrapping_add(1);
    }
    true
}

/// try_number(): returns the length consumed, or 0.
fn try_number(data: &[u8], array: &mut [u32], sep: u8, term: u8) -> u32 {
    for a in array.iter_mut() {
        *a = 0;
    }
    let size = array.len() as u32;
    let mut i: u32 = 0;
    let mut len: u32 = 0;
    while (len as usize) < data.len() && i < size {
        let c = match data.get(len as usize) {
            Some(&c) => c,
            None => return 0,
        };
        if is_digit(c) {
            if let Some(a) = array.get_mut(i as usize) {
                *a = a.wrapping_mul(10).wrapping_add(c.wrapping_sub(b'0') as u32);
            }
        } else if c == sep {
            i = i.wrapping_add(1);
        } else {
            if (c == term || term == 0) && i == size.wrapping_sub(1) {
                return len;
            }
            return 0;
        }
        len = len.wrapping_add(1);
    }
    0
}

/// try_rfc959().
fn try_rfc959(data: &[u8], cmd: &mut FtpCmd, term: u8) -> c_int {
    let mut array = [0u32; 6];
    let length = try_number(data, &mut array, b',', term);
    if length == 0 {
        return 0;
    }
    cmd.ip = (array[0] << 24) | (array[1] << 16) | (array[2] << 8) | array[3];
    cmd.set_ip = 1;
    cmd.port = ((array[4] << 8) | array[5]) as u16;
    cmd.set_port = 1;
    length as c_int
}

/// try_rfc1123().
fn try_rfc1123(data: &[u8], cmd: &mut FtpCmd, offset: &mut u32) -> c_int {
    let mut i = 0;
    while i < data.len() {
        if data.get(i).is_some_and(|&c| is_digit(c)) {
            break;
        }
        i = i.wrapping_add(1);
    }
    if i == data.len() {
        return 0;
    }
    *offset = offset.wrapping_add(i as u32);
    try_rfc959(data.get(i..).unwrap_or(&[]), cmd, 0)
}

/// get_port(): the offset after the delimiter, or 0.
fn get_port(data: &[u8], start: usize, delim: u8, cmd: &mut FtpCmd) -> c_int {
    let mut tmp_port: u16 = 0;
    let mut i = start;
    while i < data.len() {
        let c = match data.get(i) {
            Some(&c) => c,
            None => break,
        };
        if c == delim {
            if tmp_port == 0 {
                break;
            }
            cmd.port = tmp_port;
            cmd.set_port = 1;
            return i.wrapping_add(1) as c_int;
        } else if is_digit(c) {
            tmp_port = tmp_port.wrapping_mul(10).wrapping_add(c.wrapping_sub(b'0') as u16);
        } else {
            break;
        }
        i = i.wrapping_add(1);
    }
    0
}

/// get_ipv6_addr().
fn get_ipv6_addr(data: &[u8], cmd: &mut FtpCmd, term: u8) -> c_int {
    let srclen = core::cmp::min(data.len(), 0xffff) as c_int;
    let mut end: *const c_char = core::ptr::null();
    let mut dst = [0u8; 16];
    // SAFETY: `data` holds `srclen` bytes, `dst` 16; in6_pton() reads at
    // most `srclen` bytes and writes `dst` only on success.
    let ret = unsafe {
        in6_pton(
            data.as_ptr() as *const c_char,
            srclen,
            dst.as_mut_ptr(),
            term as c_int,
            &mut end,
        )
    };
    if ret > 0 {
        cmd.ip6 = dst;
        cmd.set_ip6 = 1;
        return (end as usize).wrapping_sub(data.as_ptr() as usize) as c_int;
    }
    0
}

/// try_eprt().
fn try_eprt(data: &[u8], cmd: &mut FtpCmd, l3num: u16) -> c_int {
    let (delim, proto, d2) = match (data.get(0), data.get(1), data.get(2)) {
        (Some(&a), Some(&b), Some(&c)) if data.len() > 3 => (a, b, c),
        _ => return 0,
    };
    let rest = data.get(3..).unwrap_or(&[]);
    if is_digit(delim) || delim < 33 || delim > 126 || d2 != delim {
        return 0;
    }
    if (l3num == PF_INET && proto != b'1') || (l3num == PF_INET6 && proto != b'2') {
        return 0;
    }

    let length = if proto == b'1' {
        let mut array = [0u32; 4];
        let length = try_number(rest, &mut array, b'.', delim);
        if length != 0 {
            cmd.ip = (array[0] << 24) | (array[1] << 16) | (array[2] << 8) | array[3];
            cmd.set_ip = 1;
        }
        length as c_int
    } else {
        get_ipv6_addr(rest, cmd, delim)
    };

    if length == 0 {
        return 0;
    }
    // C: get_port(data, 3 + length + 1, ...) with an int start.
    let start = (length as i64).wrapping_add(4);
    if start < 0 {
        return 0;
    }
    get_port(data, start as usize, delim, cmd)
}

/// try_epsv_response().
fn try_epsv_response(data: &[u8], cmd: &mut FtpCmd) -> c_int {
    let (delim, d1, d2) = match (data.get(0), data.get(1), data.get(2)) {
        (Some(&a), Some(&b), Some(&c)) if data.len() > 3 => (a, b, c),
        _ => return 0,
    };
    if is_digit(delim) || delim < 33 || delim > 126 || d1 != delim || d2 != delim {
        return 0;
    }
    get_port(data, 3, delim, cmd)
}

/// find_pattern(): 1 for a match, 0 for none, -1 for a partial match.
///
/// # Safety
/// `data` must point to `dlen` bytes and `pattern` to `plen`; `numoff`,
/// `numlen` and `cmd` must be valid for writes.
#[no_mangle]
pub unsafe extern "C" fn rust_ftp_find_pattern(
    data: *const u8,
    dlen: usize,
    pattern: *const u8,
    plen: usize,
    skip: u8,
    term: u8,
    getnum: c_int,
    l3num: u16,
    numoff: *mut u32,
    numlen: *mut u32,
    cmd: *mut FtpCmd,
) -> c_int {
    // SAFETY: as documented above.
    let data = unsafe { core::slice::from_raw_parts(data, dlen) };
    // SAFETY: as documented above.
    let pattern = unsafe { core::slice::from_raw_parts(pattern, plen) };
    // SAFETY: as documented above.
    let (numoff, numlen, cmd) = unsafe { (&mut *numoff, &mut *numlen, &mut *cmd) };

    if dlen <= plen {
        // Short packet: try for partial?
        return if strncasecmp_eq(data, pattern, dlen) { -1 } else { 0 };
    }
    if !strncasecmp_eq(data, pattern, plen) {
        return 0;
    }

    let mut i = plen;
    if skip != 0 {
        loop {
            match data.get(i) {
                Some(&c) if c == skip => break,
                Some(_) => {}
                None => return -1,
            }
            if i == dlen.wrapping_sub(1) {
                return -1;
            }
            i = i.wrapping_add(1);
        }
        // Skip over the last character.
        i = i.wrapping_add(1);
    }

    *numoff = i as u32;
    let rest = data.get(i..).unwrap_or(&[]);
    let n = match getnum {
        GETNUM_RFC959 => try_rfc959(rest, cmd, term),
        GETNUM_EPRT => try_eprt(rest, cmd, l3num),
        GETNUM_RFC1123 => try_rfc1123(rest, cmd, numoff),
        _ => try_epsv_response(rest, cmd),
    };
    *numlen = n as u32;
    if *numlen == 0 {
        return -1;
    }
    1
}
