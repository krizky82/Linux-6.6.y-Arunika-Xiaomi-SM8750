// SPDX-License-Identifier: GPL-2.0-only
//! xt_multiport: rule validation and the port match.
//!
//! The rule (iptables/ip6tables `-m multiport`, used by Android's netd) is a
//! list of up to 15 ports, where a set flag marks a port as the start of a
//! range ending at the next port. xt_multiport.c reads the ports from the
//! packet; the checks and the match run here.
//!
//! In C a rule whose last port starts a range would make the match read past
//! `ports[]`; `multiport_valid_ranges()` rejects such rules. Here every port
//! access is checked as well, so the match cannot read past the array even
//! for a rule that bypassed the check.

use core::ffi::c_int;

/// `-EINVAL`.
const EINVAL: c_int = 22;

/// `XT_MULTI_PORTS`.
const XT_MULTI_PORTS: usize = 15;

/// `XT_MULTIPORT_SOURCE`.
const XT_MULTIPORT_SOURCE: u8 = 0;
/// `XT_MULTIPORT_DESTINATION`.
const XT_MULTIPORT_DESTINATION: u8 = 1;
/// `XT_MULTIPORT_EITHER`.
const XT_MULTIPORT_EITHER: u8 = 2;

/// `XT_INV_PROTO` from x_tables.h.
const XT_INV_PROTO: u8 = 0x40;

/// `IPPROTO_TCP`.
const IPPROTO_TCP: u16 = 6;
/// `IPPROTO_UDP`.
const IPPROTO_UDP: u16 = 17;
/// `IPPROTO_DCCP`.
const IPPROTO_DCCP: u16 = 33;
/// `IPPROTO_SCTP`.
const IPPROTO_SCTP: u16 = 132;
/// `IPPROTO_UDPLITE`.
const IPPROTO_UDPLITE: u16 = 136;

/// `struct xt_multiport_v1`.
#[repr(C)]
pub struct XtMultiportV1 {
    /// `XT_MULTIPORT_SOURCE`, `_DESTINATION` or `_EITHER`.
    pub flags: u8,
    /// Used entries of `ports`.
    pub count: u8,
    /// Ports (host byte order).
    pub ports: [u16; XT_MULTI_PORTS],
    /// Non-zero: `ports[i]..=ports[i + 1]` is a range.
    pub pflags: [u8; XT_MULTI_PORTS],
    /// Invert the result.
    pub invert: u8,
}

/// `check()` and `multiport_valid_ranges()`, for `multiport_mt_check()` and
/// `multiport_mt6_check()`.
///
/// # Safety
/// `info` must point to a `struct xt_multiport_v1`.
#[no_mangle]
pub unsafe extern "C" fn rust_multiport_check(
    proto: u16,
    invflags: u8,
    info: *const XtMultiportV1,
) -> c_int {
    // SAFETY: the caller passes a valid rule.
    let info = unsafe { &*info };

    let proto_ok = matches!(
        proto,
        IPPROTO_TCP | IPPROTO_UDP | IPPROTO_UDPLITE | IPPROTO_SCTP | IPPROTO_DCCP
    );
    let flags_ok = matches!(
        info.flags,
        XT_MULTIPORT_SOURCE | XT_MULTIPORT_DESTINATION | XT_MULTIPORT_EITHER
    );
    if !proto_ok
        || invflags & XT_INV_PROTO != 0
        || !flags_ok
        || usize::from(info.count) > XT_MULTI_PORTS
    {
        return -EINVAL;
    }

    // multiport_valid_ranges(): a range start needs an end that is not a
    // range start itself and is not below it.
    let count = usize::from(info.count);
    let mut i = 0usize;
    while i < count {
        if info.pflags[i] != 0 {
            let end = i + 1;
            if end >= count || info.pflags[end] != 0 || info.ports[i] > info.ports[end] {
                return -EINVAL;
            }
            i = end;
        }
        i += 1;
    }
    0
}

/// `ports_match_v1()`.
///
/// # Safety
/// `info` must point to a `struct xt_multiport_v1`.
#[no_mangle]
pub unsafe extern "C" fn rust_multiport_ports_match(
    info: *const XtMultiportV1,
    src: u16,
    dst: u16,
) -> bool {
    // SAFETY: the caller passes a valid rule.
    let info = unsafe { &*info };
    let hit = (1 ^ info.invert) != 0;

    let count = usize::from(info.count).min(XT_MULTI_PORTS);
    let mut i = 0usize;
    while i < count {
        let s = info.ports[i];
        if info.pflags[i] != 0 {
            // Range port matching.
            i += 1;
            let Some(&e) = info.ports.get(i) else {
                break;
            };
            let in_src = src >= s && src <= e;
            let in_dst = dst >= s && dst <= e;
            match info.flags {
                XT_MULTIPORT_SOURCE if in_src => return hit,
                XT_MULTIPORT_DESTINATION if in_dst => return hit,
                XT_MULTIPORT_EITHER if in_src || in_dst => return hit,
                _ => {}
            }
        } else {
            // Exact port matching.
            match info.flags {
                XT_MULTIPORT_SOURCE if src == s => return hit,
                XT_MULTIPORT_DESTINATION if dst == s => return hit,
                XT_MULTIPORT_EITHER if src == s || dst == s => return hit,
                _ => {}
            }
        }
        i += 1;
    }
    info.invert != 0
}
