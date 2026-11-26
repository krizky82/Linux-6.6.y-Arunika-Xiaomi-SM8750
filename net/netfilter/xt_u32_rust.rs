// SPDX-License-Identifier: GPL-2.0-only
//! xt_u32: rule validation and the match interpreter.
//!
//! A u32 rule is a small program from userspace (iptables `-m u32`) that
//! walks the packet: load a word, mask, shift, follow it as an offset, load
//! again, and compare against ranges. xt_u32.c keeps the packet access; the
//! program runs here.
//!
//! There are no callbacks: the kernel is built with kCFI, and a Rust-to-C
//! indirect call would depend on both compilers agreeing on the type hash.
//! Instead [`rust_u32_step`] runs until it needs a word from the packet,
//! returns the offset, and is called again with the word. All C/Rust calls
//! stay direct calls.

use core::ffi::c_int;

/// `-EINVAL`.
const EINVAL: c_int = 22;

/// `XT_U32_MAXSIZE` from xt_u32.h.
const XT_U32_MAXSIZE: usize = 10;

/// `XT_U32_AND`.
const XT_U32_AND: u8 = 0;
/// `XT_U32_LEFTSH`.
const XT_U32_LEFTSH: u8 = 1;
/// `XT_U32_RIGHTSH`.
const XT_U32_RIGHTSH: u8 = 2;
/// `XT_U32_AT`.
const XT_U32_AT: u8 = 3;

/// `struct xt_u32_location_element`.
#[repr(C)]
pub struct XtU32Location {
    /// Operand.
    pub number: u32,
    /// Operation applied with `number`.
    pub nextop: u8,
}

/// `struct xt_u32_value_element`.
#[repr(C)]
pub struct XtU32Value {
    /// Lower bound, inclusive.
    pub min: u32,
    /// Upper bound, inclusive.
    pub max: u32,
}

/// `struct xt_u32_test`.
#[repr(C)]
pub struct XtU32Test {
    /// Location program.
    pub location: [XtU32Location; XT_U32_MAXSIZE + 1],
    /// Accepted ranges.
    pub value: [XtU32Value; XT_U32_MAXSIZE + 1],
    /// Used entries of `location`.
    pub nnums: u8,
    /// Used entries of `value`.
    pub nvalues: u8,
}

/// `struct xt_u32`.
#[repr(C)]
pub struct XtU32 {
    /// The tests, all of which have to match.
    pub tests: [XtU32Test; XT_U32_MAXSIZE + 1],
    /// Used entries of `tests`.
    pub ntests: u8,
    /// Invert the result (applied by the C caller).
    pub invert: u8,
}

/// Where [`rust_u32_step`] stopped.
#[repr(C)]
pub enum RustU32Action {
    /// Load the big-endian word at `RustU32State::load_off` and call again.
    Load = 0,
    /// Every test matched.
    Match = 1,
    /// A test did not match, or a location is outside the packet.
    NoMatch = 2,
}

/// Interpreter state, kept by the C caller between calls. Start zeroed.
#[repr(C)]
pub struct RustU32State {
    /// Current test.
    pub test: u32,
    /// Current location element.
    pub idx: u32,
    /// Base offset accumulated by `@`.
    pub at: u32,
    /// Current value.
    pub val: u32,
    /// What the next call resumes: 0 test start, 1 first word loaded,
    /// 2 word after `@` loaded.
    pub phase: u32,
    /// Offset to load for [`RustU32Action::Load`].
    pub load_off: u32,
}

/// `u32_mt_checkentry()`.
///
/// # Safety
/// `data` must point to a `struct xt_u32`.
#[no_mangle]
pub unsafe extern "C" fn rust_u32_checkentry(data: *const XtU32) -> c_int {
    // SAFETY: the caller passes a valid rule.
    let data = unsafe { &*data };

    if usize::from(data.ntests) > data.tests.len() {
        return -EINVAL;
    }
    for ct in &data.tests[..usize::from(data.ntests)] {
        if usize::from(ct.nnums) > ct.location.len() || usize::from(ct.nvalues) > ct.value.len() {
            return -EINVAL;
        }
        for loc in ct.location[..usize::from(ct.nnums)].iter().skip(1) {
            if matches!(loc.nextop, XT_U32_LEFTSH | XT_U32_RIGHTSH) && loc.number >= 32 {
                return -EINVAL;
            }
        }
    }
    0
}

/// Run `u32_match_it()` until it needs a word from the packet.
///
/// `loaded` is the word asked for by the previous call (ignored on the first
/// call). A rule that `rust_u32_checkentry` would reject never matches here,
/// instead of reading past the arrays.
///
/// # Safety
/// `data` must point to a `struct xt_u32` and `st` to a state that is either
/// zeroed or was left by the previous call for the same packet.
#[no_mangle]
pub unsafe extern "C" fn rust_u32_step(
    data: *const XtU32,
    skb_len: u32,
    st: *mut RustU32State,
    loaded: u32,
) -> RustU32Action {
    // SAFETY: the caller passes valid pointers.
    let (data, st) = unsafe { (&*data, &mut *st) };

    loop {
        match st.phase {
            0 => {
                if st.test >= u32::from(data.ntests) {
                    return RustU32Action::Match;
                }
                let Some(ct) = data.tests.get(st.test as usize) else {
                    return RustU32Action::NoMatch;
                };
                st.at = 0;
                let pos = ct.location[0].number;
                // skb_len >= 4 is checked first, so this cannot wrap.
                if skb_len < 4 || pos > skb_len.wrapping_sub(4) {
                    return RustU32Action::NoMatch;
                }
                st.load_off = pos;
                st.phase = 1;
                return RustU32Action::Load;
            }
            1 | 2 => {
                st.val = loaded;
                // Resuming after the first word starts the location loop at
                // 1; after an `@` load it continues past that element.
                // idx < nnums <= 255.
                st.idx = if st.phase == 1 { 1 } else { st.idx.wrapping_add(1) };
                st.phase = 3;
            }
            _ => {
                let Some(ct) = data.tests.get(st.test as usize) else {
                    return RustU32Action::NoMatch;
                };
                let nnums = u32::from(ct.nnums);
                while st.idx < nnums {
                    let Some(loc) = ct.location.get(st.idx as usize) else {
                        return RustU32Action::NoMatch;
                    };
                    let number = loc.number;
                    match loc.nextop {
                        XT_U32_AND => st.val &= number,
                        // checkentry rejects shifts >= 32; never panic on one.
                        XT_U32_LEFTSH => st.val = st.val.checked_shl(number).unwrap_or(0),
                        XT_U32_RIGHTSH => st.val = st.val.checked_shr(number).unwrap_or(0),
                        XT_U32_AT => {
                            let Some(at) = st.at.checked_add(st.val) else {
                                return RustU32Action::NoMatch;
                            };
                            st.at = at;
                            let pos = number;
                            let Some(end) = at.checked_add(4) else {
                                return RustU32Action::NoMatch;
                            };
                            // skb_len >= at + 4 here, and pos <= skb_len -
                            // at - 4, so neither expression wraps.
                            if skb_len < end || pos > skb_len.wrapping_sub(end) {
                                return RustU32Action::NoMatch;
                            }
                            st.load_off = at.wrapping_add(pos);
                            st.phase = 2;
                            return RustU32Action::Load;
                        }
                        _ => {}
                    }
                    // idx < nnums <= 255.
                    st.idx = st.idx.wrapping_add(1);
                }

                // Run over the "," and ":" operands.
                let nvals = usize::from(ct.nvalues);
                let Some(values) = ct.value.get(..nvals) else {
                    return RustU32Action::NoMatch;
                };
                if !values.iter().any(|v| v.min <= st.val && st.val <= v.max) {
                    return RustU32Action::NoMatch;
                }
                // test < ntests <= 255.
                st.test = st.test.wrapping_add(1);
                st.phase = 0;
            }
        }
    }
}
