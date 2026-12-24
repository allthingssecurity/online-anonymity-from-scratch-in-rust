//! Finding large primes: draw a number, test it, and draw again.

use crate::big::Big;
use crate::error::Error;
use crate::random::Random;

/// Rounds of the test for each number. A number that is not prime gets
/// through one round at most 1 time in 4, so through 20 less than once
/// in a million million.
const ROUNDS: usize = 20;

/// The primes below `limit`, found by trying to divide.
pub fn small_primes(limit: u64) -> Vec<u64> {
    let mut primes: Vec<u64> = Vec::new();
    for n in 2..limit {
        if primes.iter().all(|p| n % p != 0) {
            primes.push(n);
        }
    }
    primes
}

/// The test of Miller and Rabin, with random numbers as witnesses.
pub fn is_prime(n: &Big, random: &mut Random) -> Result<bool, Error> {
    let (one, two) = (Big::one(), Big::from_u64(2));
    if *n <= Big::from_u64(3) {
        return Ok(*n >= two);
    }
    if n.is_even() {
        return Ok(false);
    }
    for _ in 0..ROUNDS {
        // from 2 to n - 2
        let witness = random.below(&n.sub(&Big::from_u64(3)))?.add(&two);
        if speaks_against(&witness, n, &one) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Does this witness show that `n` is not a prime?
fn speaks_against(witness: &Big, n: &Big, one: &Big) -> bool {
    let last = n.sub(one); // the last hour, one before 0
    let mut exp = last.clone();
    let mut halvings = 0;
    while exp.is_even() {
        exp = exp.divrem(&Big::from_u64(2)).0;
        halvings += 1;
    }
    let mut hour = witness.pow_on(&exp, n);
    if hour == *one || hour == last {
        return false;
    }
    for _ in 1..halvings {
        hour = hour.mul_on(&hour, n);
        if hour == last {
            return false;
        }
    }
    true
}

/// A random prime with exactly `bits` binary digits. The two highest are
/// both 1, so that two such primes multiply to exactly twice as many.
pub fn random_prime(bits: usize, random: &mut Random) -> Result<Big, Error> {
    assert!(bits >= 8, "too few binary digits to choose from");
    let small = small_primes(2000);
    let top_two = Big::from_u64(3).mul(&power_of_two(bits - 2));
    loop {
        let mut n = top_two.add(&random.bits(bits - 2)?);
        if n.is_even() {
            n = n.add(&Big::one());
        }
        let divides = |p: &u64| {
            let p = Big::from_u64(*p);
            p < n && n.on(&p).is_zero()
        };
        if !small.iter().any(divides) && is_prime(&n, random)? {
            return Ok(n);
        }
    }
}

fn power_of_two(exp: usize) -> Big {
    let mut limbs = vec![0; exp / 64];
    limbs.push(1 << (exp % 64));
    Big::from_limbs(limbs)
}

/// The smallest divisor of `n` above 1, and how many numbers were tried.
pub fn smallest_divisor(n: u64) -> (u64, u64) {
    let mut d = 2;
    while d * d <= n {
        if n.is_multiple_of(d) {
            return (d, d - 1);
        }
        d += 1;
    }
    (n, d - 2)
}
