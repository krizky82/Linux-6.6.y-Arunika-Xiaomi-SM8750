// SPDX-License-Identifier: GPL-2.0-only
//! devfreq simple ondemand governor: the frequency selection policy.
//!
//! governor_simpleondemand.c keeps the devfreq plumbing (statistics update,
//! the overflow shifting of the counters, writing the result back); the
//! arithmetic and the decision are here.

use core::ffi::{c_int, c_uint, c_ulong};

/// `DEVFREQ_MAX_FREQ` from devfreq.h.
const DEVFREQ_MAX_FREQ: c_ulong = c_ulong::MAX;

/// `-EINVAL`.
const EINVAL: c_int = 22;

/// Select the target frequency from the bus utilisation.
///
/// Writes the chosen frequency to `freq` and returns 0, or returns `-EINVAL`
/// when the thresholds are inconsistent. Any counter values are accepted:
/// none of the arithmetic below can overflow (and so panic with
/// CONFIG_RUST_OVERFLOW_CHECKS).
///
/// # Safety
/// `freq` must be a valid pointer to a `unsigned long`.
#[no_mangle]
pub unsafe extern "C" fn rust_simple_ondemand_target(
    busy_time: c_ulong,
    total_time: c_ulong,
    current_frequency: c_ulong,
    upthreshold: c_uint,
    downdifferential: c_uint,
    freq: *mut c_ulong,
) -> c_int {
    let up = upthreshold as u64;
    let down = downdifferential as u64;

    if upthreshold > 100 || upthreshold < downdifferential {
        return -EINVAL;
    }

    let busy = busy_time as u64;
    let total = total_time as u64;

    // Nothing measured yet, or nothing to scale a frequency from: run at the
    // maximum.
    if total_time == 0 || current_frequency == 0 {
        unsafe { freq.write(DEVFREQ_MAX_FREQ) };
        return 0;
    }

    // The caller only shifts the counters right by 7 once, so they can still
    // be large here. With CONFIG_RUST_OVERFLOW_CHECKS an overflowing
    // multiplication would panic, where the C version wraps. Compare in 128
    // bits (multiplication only: a 128 bit division would need __udivti3,
    // which the kernel does not provide).
    let busy_pct = busy as u128 * 100;

    // Busy enough to justify the maximum frequency.
    if busy_pct > total as u128 * up as u128 {
        unsafe { freq.write(DEVFREQ_MAX_FREQ) };
        return 0;
    }

    // Close to the threshold: stay where we are.
    // up >= down is checked above.
    if busy_pct > total as u128 * up.wrapping_sub(down) as u128 {
        unsafe { freq.write(current_frequency) };
        return 0;
    }

    // Scale the frequency by the load, aiming slightly above the busy share
    // so the device does not sit just below the threshold.
    //
    // Here busy * 100 <= total * (up - down), so busy < total. If
    // busy * current_frequency does not fit in 64 bits, scale both counters
    // down further, as the caller's overflow shift does: the ratio is what
    // matters, and total stays >= busy > 0. Results the C version gets
    // without overflowing are unchanged.
    let cur = current_frequency as u64;
    let (mut b, mut t) = (busy, total);
    while b.checked_mul(cur).is_none() {
        b >>= 1;
        t >>= 1;
    }
    let divisor = up.wrapping_sub(down / 2);
    if t == 0 || divisor == 0 {
        unsafe { freq.write(DEVFREQ_MAX_FREQ) };
        return 0;
    }
    let scaled = b * cur / t;
    let target = scaled.checked_mul(100).map_or(DEVFREQ_MAX_FREQ, |x| x / divisor);

    unsafe { freq.write(target) };
    0
}
