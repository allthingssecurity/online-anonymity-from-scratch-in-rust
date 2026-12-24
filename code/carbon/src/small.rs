//! Sums on a small clock, with numbers that fit in one machine word.
//! Keep the clock below 2^32 hours, so that a product always fits.

/// Multiply 1 by `base`, `exp` times, on a clock of `clock` hours.
pub fn pow(base: u64, exp: u64, clock: u64) -> u64 {
    let mut hour = 1;
    for _ in 0..exp {
        hour = hour * base % clock;
    }
    hour
}

/// The undo number of `a`: the one that multiplies with it to 1.
/// Tries every hour. Some numbers have none, and then this is `None`.
pub fn inverse(a: u64, clock: u64) -> Option<u64> {
    (1..clock).find(|b| a * b % clock == 1)
}
