// SPDX-License-Identifier: GPL-2.0-or-later
//! ASN.1 BER/DER/CER decoder: the bytecode machine of asn1_decoder.c.
//!
//! The data decoded here is untrusted: X.509 certificates and PKCS#7
//! messages from userspace (add_key(), module and firmware signatures),
//! RSA keys, and the other users of asn1_ber_decoder(). The bytecode
//! (`machine`) is produced at build time by scripts/asn1_compiler.
//!
//! asn1_decoder.c calls the action functions itself: an indirect call from
//! Rust into C would trap under kCFI, because rustc and clang hash the
//! function type differently. So the machine is resumable: whenever an
//! action is due, [`rust_asn1_step`] stores its arguments, advances the
//! state past the operation, and returns [`STEP_ACTION`]; C makes the call
//! and, if the action succeeded, steps again.
//!
//! Every read is bounds checked. The arithmetic is the C arithmetic: the
//! `size_t` subtractions wrap as in C, the jump stack holds `unsigned char`
//! and the constructed-type stacks `unsigned short`. Where C would read
//! outside `data` or `machine` (it relies on its earlier checks), this
//! reports an error instead.

use core::ffi::c_int;

/// `-EBADMSG`.
const EBADMSG: c_int = 74;

/// The machine completed (`ASN1_OP_COMPLETE` with empty stacks).
const STEP_DONE: c_int = 0;
/// Call `actions[st.act](context, st.act_hdr, st.act_tag, data + st.act_off, st.act_len)`.
const STEP_ACTION: c_int = 1;

/// `ERR_STACKS`: `ASN1_OP_COMPLETE` with non-empty stacks (C prints jsp, csp).
const ERR_STACKS: u8 = 1;
/// `ERR_RESERVED`: a reserved opcode (C prints err_op, pc).
const ERR_RESERVED: u8 = 2;

const ASN1_OP_MATCH__SKIP: u8 = 0x01;
const ASN1_OP_MATCH__ACT: u8 = 0x02;
const ASN1_OP_MATCH__ANY: u8 = 0x08;
const ASN1_OP_MATCH__COND: u8 = 0x10;
const ASN1_OP__MATCHES_TAG: u8 = 0x1b;
const ASN1_OP_END__OF: u8 = 0x02;
const ASN1_OP_END__ACT: u8 = 0x04;
const ASN1_OP__NR: usize = 0x29;

const ASN1_CONS_BIT: u8 = 0x20;
const ASN1_LONG_TAG: u8 = 0x1f;
const ASN1_EOC: u8 = 0;
const ASN1_INDEFINITE_LENGTH: usize = 0x80;

const FLAG_INDEFINITE_LENGTH: u8 = 0x01;
const FLAG_MATCHED: u8 = 0x02;
const FLAG_LAST_MATCHED: u8 = 0x04;
const FLAG_CONS: u8 = 0x20;

const NR_CONS_STACK: usize = 10;
const NR_JUMP_STACK: usize = 10;

/// `asn1_op_lengths[]`.
const OP_LENGTHS: [u8; ASN1_OP__NR] = {
    let mut t = [0u8; ASN1_OP__NR];
    t[0x00] = 2; // MATCH
    t[0x01] = 2; // MATCH_OR_SKIP
    t[0x02] = 3; // MATCH_ACT
    t[0x03] = 3; // MATCH_ACT_OR_SKIP
    t[0x04] = 3; // MATCH_JUMP
    t[0x05] = 3; // MATCH_JUMP_OR_SKIP
    t[0x08] = 1; // MATCH_ANY
    t[0x09] = 1; // MATCH_ANY_OR_SKIP
    t[0x0a] = 2; // MATCH_ANY_ACT
    t[0x0b] = 2; // MATCH_ANY_ACT_OR_SKIP
    t[0x11] = 2; // COND_MATCH_OR_SKIP
    t[0x13] = 3; // COND_MATCH_ACT_OR_SKIP
    t[0x15] = 3; // COND_MATCH_JUMP_OR_SKIP
    t[0x18] = 1; // COND_MATCH_ANY
    t[0x19] = 1; // COND_MATCH_ANY_OR_SKIP
    t[0x1a] = 2; // COND_MATCH_ANY_ACT
    t[0x1b] = 2; // COND_MATCH_ANY_ACT_OR_SKIP
    t[0x1c] = 1; // COND_FAIL
    t[0x1d] = 1; // COMPLETE
    t[0x1e] = 2; // ACT
    t[0x1f] = 2; // MAYBE_ACT
    t[0x20] = 1; // END_SEQ
    t[0x21] = 1; // END_SET
    t[0x22] = 2; // END_SEQ_OF
    t[0x23] = 2; // END_SET_OF
    t[0x24] = 2; // END_SEQ_ACT
    t[0x25] = 2; // END_SET_ACT
    t[0x26] = 3; // END_SEQ_OF_ACT
    t[0x27] = 3; // END_SET_OF_ACT
    t[0x28] = 1; // RETURN
    t
};

/// The decoder state, `struct rust_asn1_state` in asn1_decoder.c.
#[repr(C)]
pub struct Asn1State {
    /// Size of the whole `data` buffer.
    pub buflen: usize,
    /// End of the innermost constructed element (C `datalen`).
    pub datalen: usize,
    /// Machine program counter.
    pub pc: usize,
    /// Data cursor.
    pub dp: usize,
    /// Start of the current element's contents.
    pub tdp: usize,
    /// Length of the current element.
    pub len: usize,
    /// Action arguments, valid after [`STEP_ACTION`].
    pub act_off: usize,
    /// Action: length of the value.
    pub act_len: usize,
    /// Action: index into the action table.
    pub act: u8,
    /// Action: header length.
    pub act_hdr: u8,
    /// Action: tag.
    pub act_tag: u8,
    /// Last tag read from the data.
    pub tag: u8,
    /// Constructed-type stack depth.
    pub csp: u8,
    /// Jump stack depth.
    pub jsp: u8,
    /// Tag expected by the current op.
    pub optag: u8,
    /// Header length of the current element.
    pub hdr: u8,
    /// `FLAG_*` bits.
    pub flags: u8,
    /// [`ERR_STACKS`] or [`ERR_RESERVED`] when the step failed with a
    /// message C prints with pr_err(); 0 otherwise.
    pub err: u8,
    /// The reserved opcode for [`ERR_RESERVED`].
    pub err_op: u8,
    /// Return addresses (`unsigned char`, as in C).
    pub jump_stack: [u8; NR_JUMP_STACK],
    /// Header lengths of the open constructed types.
    pub cons_hdrlen_stack: [u8; NR_CONS_STACK],
    /// Content starts of the open constructed types.
    pub cons_dp_stack: [u16; NR_CONS_STACK],
    /// Saved `datalen`s; 0 for an indefinite length.
    pub cons_datalen_stack: [u16; NR_CONS_STACK],
}

/// Byte `i` of `s`, or `None` where C would read outside the buffer.
#[inline]
fn at(s: &[u8], i: usize) -> Option<u8> {
    s.get(i).copied()
}

/// `asn1_find_indefinite_length()`: on success the element length; `dp` is
/// updated as in C.
fn find_indefinite_length(data: &[u8], datalen: usize, dp_io: &mut usize) -> Option<usize> {
    let start = *dp_io;
    let mut dp = start;
    let mut indef_level: i32 = 1;

    loop {
        if datalen.wrapping_sub(dp) < 2 {
            break;
        }

        let tag = at(data, dp)?;
        dp = dp.wrapping_add(1);
        if tag == ASN1_EOC {
            let b = at(data, dp)?;
            dp = dp.wrapping_add(1);
            if b != 0 {
                break;
            }
            indef_level = indef_level.wrapping_sub(1);
            if indef_level <= 0 {
                *dp_io = dp;
                return Some(dp.wrapping_sub(start));
            }
            continue;
        }

        if tag & 0x1f == ASN1_LONG_TAG {
            let mut overrun = false;
            loop {
                if datalen.wrapping_sub(dp) < 2 {
                    overrun = true;
                    break;
                }
                let tmp = at(data, dp)?;
                dp = dp.wrapping_add(1);
                if tmp & 0x80 == 0 {
                    break;
                }
            }
            if overrun {
                break;
            }
        }

        let mut len = at(data, dp)? as usize;
        dp = dp.wrapping_add(1);
        if len > 0x7f {
            if len == ASN1_INDEFINITE_LENGTH {
                if tag & ASN1_CONS_BIT == 0 {
                    break;
                }
                indef_level = indef_level.wrapping_add(1);
                continue;
            }
            let mut n = len.wrapping_sub(0x80);
            if n > core::mem::size_of::<usize>() - 1 {
                break;
            }
            if n > datalen.wrapping_sub(dp) {
                break;
            }
            len = 0;
            while n > 0 {
                len <<= 8;
                len |= at(data, dp)? as usize;
                dp = dp.wrapping_add(1);
                n = n.wrapping_sub(1);
            }
        }
        if len > datalen.wrapping_sub(dp) {
            break;
        }
        dp = dp.wrapping_add(len);
    }

    *dp_io = dp;
    None
}

/// Runs the machine until it completes, fails, or needs an action.
///
/// Returns [`STEP_DONE`], [`STEP_ACTION`], or `-EBADMSG`.
///
/// # Safety
/// `machine` must point to `machlen` bytes and `data` to `st.buflen` bytes;
/// `st` must have been zeroed apart from `buflen` and `datalen` (both the
/// data size) before the first step, and passed back unchanged afterwards.
#[no_mangle]
pub unsafe extern "C" fn rust_asn1_step(
    machine: *const u8,
    machlen: usize,
    data: *const u8,
    st: *mut Asn1State,
) -> c_int {
    // SAFETY: as documented above.
    let st = unsafe { &mut *st };
    // A null pointer is not a valid slice even with length 0 (e.g.
    // asn1_ber_decoder(decoder, ctx, NULL, 0) from an empty key payload):
    // treat it as empty, which the machine then rejects with -EBADMSG.
    let machine: &[u8] = if machine.is_null() || machlen == 0 {
        &[]
    } else {
        // SAFETY: as documented above.
        unsafe { core::slice::from_raw_parts(machine, machlen) }
    };
    let data: &[u8] = if data.is_null() || st.buflen == 0 {
        &[]
    } else {
        // SAFETY: as documented above.
        unsafe { core::slice::from_raw_parts(data, st.buflen) }
    };

    match run(machine, data, st) {
        Some(r) => r,
        None => -EBADMSG,
    }
}

/// The body of [`rust_asn1_step`]; `None` is any decode error.
fn run(machine: &[u8], data: &[u8], st: &mut Asn1State) -> Option<c_int> {
    let machlen = machine.len();
    st.err = 0;

    loop {
        if st.pc >= machlen {
            return None; // machine overrun
        }
        let op = at(machine, st.pc)?;
        let oplen = match OP_LENGTHS.get(op as usize) {
            Some(&l) => l as usize,
            // C would index past asn1_op_lengths[] here.
            None => {
                st.err = ERR_RESERVED;
                st.err_op = op;
                return None;
            }
        };
        if st.pc.wrapping_add(oplen) > machlen {
            return None; // machine overrun
        }

        if op <= ASN1_OP__MATCHES_TAG {
            // Skip conditional matches if possible.
            if (op & ASN1_OP_MATCH__COND != 0 && st.flags & FLAG_MATCHED != 0)
                || (op & ASN1_OP_MATCH__SKIP != 0 && st.dp == st.datalen)
            {
                st.flags &= !FLAG_LAST_MATCHED;
                st.pc = st.pc.wrapping_add(oplen);
                continue;
            }

            st.flags = 0;
            st.hdr = 2;

            if st.datalen.wrapping_sub(st.dp) < 2 {
                return None; // data overrun
            }
            st.tag = at(data, st.dp)?;
            st.dp = st.dp.wrapping_add(1);
            if st.tag & 0x1f == ASN1_LONG_TAG {
                return None; // long tag not supported
            }

            if op & ASN1_OP_MATCH__ANY == 0 {
                st.optag = at(machine, st.pc.wrapping_add(1))?;
                st.flags |= st.optag & FLAG_CONS;

                let mut tmp = st.optag ^ st.tag;
                tmp &= !(st.optag & ASN1_CONS_BIT);
                if tmp != 0 {
                    if op & ASN1_OP_MATCH__SKIP != 0 {
                        st.pc = st.pc.wrapping_add(oplen);
                        st.dp = st.dp.wrapping_sub(1);
                        continue;
                    }
                    return None; // tag mismatch
                }
            }
            st.flags |= FLAG_MATCHED;

            st.len = at(data, st.dp)? as usize;
            st.dp = st.dp.wrapping_add(1);
            if st.len > 0x7f {
                if st.len == ASN1_INDEFINITE_LENGTH {
                    if st.tag & ASN1_CONS_BIT == 0 {
                        return None; // indefinite len primitive
                    }
                    st.flags |= FLAG_INDEFINITE_LENGTH;
                    if 2 > st.datalen.wrapping_sub(st.dp) {
                        return None; // data overrun
                    }
                } else {
                    // C: int n = len - 0x80; len is at most 0xff here.
                    let n = st.len.wrapping_sub(0x80);
                    if n > 2 {
                        return None; // length too long
                    }
                    if n > st.datalen.wrapping_sub(st.dp) {
                        return None; // data overrun
                    }
                    st.hdr = st.hdr.wrapping_add(n as u8);
                    st.len = 0;
                    for _ in 0..n {
                        st.len <<= 8;
                        st.len |= at(data, st.dp)? as usize;
                        st.dp = st.dp.wrapping_add(1);
                    }
                    if st.len > st.datalen.wrapping_sub(st.dp) {
                        return None; // data overrun
                    }
                }
            } else if st.len > st.datalen.wrapping_sub(st.dp) {
                return None; // data overrun
            }

            if st.flags & FLAG_CONS != 0 {
                let csp = st.csp as usize;
                if csp >= NR_CONS_STACK {
                    return None; // cons stack overflow
                }
                st.cons_dp_stack[csp] = st.dp as u16;
                st.cons_hdrlen_stack[csp] = st.hdr;
                if st.flags & FLAG_INDEFINITE_LENGTH == 0 {
                    st.cons_datalen_stack[csp] = st.datalen as u16;
                    st.datalen = st.dp.wrapping_add(st.len);
                } else {
                    st.cons_datalen_stack[csp] = 0;
                }
                st.csp = st.csp.wrapping_add(1);
            }

            st.tdp = st.dp;
        }

        match op {
            0x00 | 0x01 | 0x02 | 0x03 | 0x08 | 0x09 | 0x0a | 0x0b | 0x11 | 0x13 | 0x18 | 0x19
            | 0x1a | 0x1b => {
                if st.flags & FLAG_CONS == 0 && st.flags & FLAG_INDEFINITE_LENGTH != 0 {
                    let mut tmp = st.dp;
                    st.len = find_indefinite_length(data, st.datalen, &mut tmp)?;
                }

                let act = if op & ASN1_OP_MATCH__ACT != 0 {
                    Some(if op & ASN1_OP_MATCH__ANY != 0 {
                        at(machine, st.pc.wrapping_add(1))?
                    } else {
                        at(machine, st.pc.wrapping_add(2))?
                    })
                } else {
                    None
                };
                if let Some(act) = act {
                    st.act = act;
                    st.act_hdr = st.hdr;
                    st.act_tag = st.tag;
                    st.act_off = st.dp;
                    st.act_len = st.len;
                }

                if st.flags & FLAG_CONS == 0 {
                    st.dp = st.dp.wrapping_add(st.len);
                }
                st.pc = st.pc.wrapping_add(oplen);
                if act.is_some() {
                    return Some(STEP_ACTION);
                }
            }

            0x04 | 0x05 | 0x15 => {
                let jsp = st.jsp as usize;
                if jsp == NR_JUMP_STACK {
                    return None; // jump stack overflow
                }
                // C stores pc into an unsigned char.
                *st.jump_stack.get_mut(jsp)? = st.pc.wrapping_add(oplen) as u8;
                st.jsp = st.jsp.wrapping_add(1);
                st.pc = at(machine, st.pc.wrapping_add(2))? as usize;
            }

            0x1c => {
                if st.flags & FLAG_MATCHED == 0 {
                    return None; // tag mismatch
                }
                st.pc = st.pc.wrapping_add(oplen);
            }

            0x1d => {
                if st.jsp != 0 || st.csp != 0 {
                    st.err = ERR_STACKS;
                    return None;
                }
                return Some(STEP_DONE);
            }

            0x20..=0x27 => {
                // END_SET and END_SET_ACT require a match.
                if (op == 0x21 || op == 0x25) && st.flags & FLAG_MATCHED == 0 {
                    return None; // tag mismatch
                }

                if st.csp == 0 {
                    return None; // cons stack underflow
                }
                st.csp = st.csp.wrapping_sub(1);
                let csp = st.csp as usize;
                st.tdp = *st.cons_dp_stack.get(csp)? as usize;
                st.hdr = *st.cons_hdrlen_stack.get(csp)?;
                st.len = st.datalen;
                st.datalen = *st.cons_datalen_stack.get(csp)? as usize;

                if st.datalen == 0 {
                    // Indefinite length: check for the EOC.
                    st.datalen = st.len;
                    if st.datalen.wrapping_sub(st.dp) < 2 {
                        return None; // data overrun
                    }
                    let b = at(data, st.dp)?;
                    st.dp = st.dp.wrapping_add(1);
                    if b != 0 {
                        if op & ASN1_OP_END__OF != 0 {
                            st.dp = st.dp.wrapping_sub(1);
                            st.csp = st.csp.wrapping_add(1);
                            st.pc = at(machine, st.pc.wrapping_add(1))? as usize;
                            continue;
                        }
                        return None; // missing EOC
                    }
                    let b = at(data, st.dp)?;
                    st.dp = st.dp.wrapping_add(1);
                    if b != 0 {
                        return None; // invalid EOC
                    }
                    st.len = st.dp.wrapping_sub(st.tdp).wrapping_sub(2);
                } else {
                    if st.dp < st.len && op & ASN1_OP_END__OF != 0 {
                        st.datalen = st.len;
                        st.csp = st.csp.wrapping_add(1);
                        st.pc = at(machine, st.pc.wrapping_add(1))? as usize;
                        continue;
                    }
                    if st.dp != st.len {
                        return None; // cons length error
                    }
                    st.len = st.len.wrapping_sub(st.tdp);
                }

                let act = if op & ASN1_OP_END__ACT != 0 {
                    Some(if op & ASN1_OP_END__OF != 0 {
                        at(machine, st.pc.wrapping_add(2))?
                    } else {
                        at(machine, st.pc.wrapping_add(1))?
                    })
                } else {
                    None
                };
                st.pc = st.pc.wrapping_add(oplen);
                if let Some(act) = act {
                    st.act = act;
                    st.act_hdr = st.hdr;
                    st.act_tag = 0;
                    st.act_off = st.tdp;
                    st.act_len = st.len;
                    return Some(STEP_ACTION);
                }
            }

            0x1e | 0x1f => {
                if op == 0x1f && st.flags & FLAG_LAST_MATCHED == 0 {
                    st.pc = st.pc.wrapping_add(oplen);
                    continue;
                }
                st.act = at(machine, st.pc.wrapping_add(1))?;
                st.act_hdr = st.hdr;
                st.act_tag = st.tag;
                st.act_off = st.tdp;
                st.act_len = st.len;
                st.pc = st.pc.wrapping_add(oplen);
                return Some(STEP_ACTION);
            }

            0x28 => {
                if st.jsp == 0 {
                    return None; // jump stack underflow
                }
                st.jsp = st.jsp.wrapping_sub(1);
                st.pc = *st.jump_stack.get(st.jsp as usize)? as usize;
                st.flags |= FLAG_MATCHED | FLAG_LAST_MATCHED;
            }

            _ => {
                st.err = ERR_RESERVED;
                st.err_op = op;
                return None;
            }
        }
    }
}
