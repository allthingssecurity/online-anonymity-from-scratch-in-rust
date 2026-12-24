//! Whole numbers of any size, zero or more.
//!
//! A number is a list of limbs, the lowest first. A limb is one 64-bit
//! piece, and plays the part that a digit plays on paper. All the sums
//! below are the ones from school, with limbs for digits.

use std::cmp::Ordering;
use std::fmt;

use crate::error::Error;
use crate::hex::short;

/// `limbs[0]` is the lowest. The highest limb is never 0, so that each
/// number has one form only, and zero is the empty list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Big {
    limbs: Vec<u64>,
}

impl Big {
    /// The number with these limbs, lowest first.
    pub fn from_limbs(mut limbs: Vec<u64>) -> Big {
        while limbs.last() == Some(&0) {
            limbs.pop();
        }
        Big { limbs }
    }

    pub fn from_u64(n: u64) -> Big {
        Big::from_limbs(vec![n])
    }

    pub fn zero() -> Big {
        Big::from_u64(0)
    }

    pub fn one() -> Big {
        Big::from_u64(1)
    }

    pub fn limbs(&self) -> &[u64] {
        &self.limbs
    }

    pub fn is_zero(&self) -> bool {
        self.limbs.is_empty()
    }

    pub fn is_even(&self) -> bool {
        !self.bit(0)
    }

    /// Limb `i`, or 0 above the top.
    fn limb(&self, i: usize) -> u64 {
        self.limbs.get(i).copied().unwrap_or(0)
    }

    /// How many binary digits the number has: 5 for 23, which is 10111.
    pub fn bits(&self) -> usize {
        match self.limbs.last() {
            None => 0,
            Some(top) => 64 * self.limbs.len() - top.leading_zeros() as usize,
        }
    }

    /// Binary digit `i`, counted from the lowest, which is number 0.
    pub fn bit(&self, i: usize) -> bool {
        (self.limb(i / 64) >> (i % 64)) & 1 == 1
    }

    /// The sum: add limb by limb and carry, as on paper.
    pub fn add(&self, other: &Big) -> Big {
        let mut sum = Vec::new();
        let mut carry = 0;
        for i in 0..self.limbs.len().max(other.limbs.len()) {
            let s = self.limb(i) as u128 + other.limb(i) as u128 + carry;
            sum.push(s as u64); // what fits in this limb stays
            carry = s >> 64; // the rest goes to the next one
        }
        sum.push(carry as u64);
        Big::from_limbs(sum)
    }

    /// The difference: take away limb by limb and borrow, as on paper.
    /// Panics if `other` is the larger one.
    pub fn sub(&self, other: &Big) -> Big {
        assert!(self >= other, "there are no numbers below zero here");
        let mut left = Vec::new();
        let mut borrow = false;
        for i in 0..self.limbs.len() {
            let (d, short) = self.limb(i).overflowing_sub(other.limb(i));
            let (d, again) = d.overflowing_sub(borrow as u64);
            left.push(d);
            borrow = short || again;
        }
        Big::from_limbs(left)
    }

    /// The product: every limb times every limb, each row one place
    /// further along, as on paper.
    pub fn mul(&self, other: &Big) -> Big {
        let mut out = vec![0; self.limbs.len() + other.limbs.len()];
        for (i, &a) in self.limbs.iter().enumerate() {
            let mut carry = 0;
            for (j, &b) in other.limbs.iter().enumerate() {
                // the largest possible total just fits in a u128
                let t = a as u128 * b as u128 + out[i + j] as u128 + carry;
                out[i + j] = t as u64;
                carry = t >> 64;
            }
            out[i + other.limbs.len()] = carry as u64;
        }
        Big::from_limbs(out)
    }

    /// How often `d` goes into the number, and what is left: long
    /// division. Panics if `d` is zero, as Rust's own `/` does.
    pub fn divrem(&self, d: &Big) -> (Big, Big) {
        let top = *d.limbs.last().expect("division by zero");
        if d.limbs.len() == 1 {
            return self.divrem_limb(top);
        }
        // Double both until the divisor's top bit is 1. The answer stays
        // the same, and a guess from the top limbs is at most 2 too large.
        let shift = top.leading_zeros();
        let (n, d) = (self.shift_up(shift), d.shift_up(shift));
        let size = d.limbs.len();
        let top = d.limbs[size - 1] as u128;
        let mut times = vec![0; n.limbs.len()];
        let mut left = Big::zero();
        for i in (0..n.limbs.len()).rev() {
            left.bring_down(n.limbs[i]);
            if left < d {
                continue;
            }
            let start =
                (left.limb(size) as u128) << 64 | left.limb(size - 1) as u128;
            let mut guess = (start / top).min(u64::MAX as u128) as u64;
            let mut taken = d.mul(&Big::from_u64(guess));
            while taken > left {
                guess -= 1;
                taken = taken.sub(&d);
            }
            left = left.sub(&taken);
            times[i] = guess;
        }
        (Big::from_limbs(times), left.shift_down(shift))
    }

    /// Division by a number of one limb.
    fn divrem_limb(&self, d: u64) -> (Big, Big) {
        let mut times = vec![0; self.limbs.len()];
        let mut left = 0;
        for i in (0..self.limbs.len()).rev() {
            let now = (left as u128) << 64 | self.limbs[i] as u128;
            times[i] = (now / d as u128) as u64;
            left = (now % d as u128) as u64;
        }
        (Big::from_limbs(times), Big::from_u64(left))
    }

    /// "Bring down the next digit": one place up, with `low` at the end.
    fn bring_down(&mut self, low: u64) {
        if low != 0 || !self.is_zero() {
            self.limbs.insert(0, low);
        }
    }

    /// Doubled `s` times, for `s` below 64.
    fn shift_up(&self, s: u32) -> Big {
        self.mul(&Big::from_u64(1 << s))
    }

    /// Halved `s` times, for `s` below 64.
    fn shift_down(&self, s: u32) -> Big {
        self.divrem_limb(1 << s).0
    }

    /// The hour on a clock: what is left after going round and round.
    pub fn on(&self, clock: &Big) -> Big {
        if self < clock {
            return self.clone();
        }
        self.divrem(clock).1
    }

    /// The product on a clock.
    pub fn mul_on(&self, other: &Big, clock: &Big) -> Big {
        self.mul(other).on(clock)
    }

    /// `self` multiplied by itself `exp` times, on a clock.
    pub fn pow_on(&self, exp: &Big, clock: &Big) -> Big {
        let mut hour = Big::one().on(clock);
        for i in (0..exp.bits()).rev() {
            hour = hour.mul_on(&hour, clock);
            if exp.bit(i) {
                hour = hour.mul_on(self, clock);
            }
        }
        hour
    }

    /// The undo number: `self` times it is 1 on the clock. `None` when
    /// the two numbers share a divisor.
    pub fn inverse_on(&self, clock: &Big) -> Option<Big> {
        // Each pair (x, left) keeps the promise self * x = left.
        let (mut x0, mut left0) = (Big::zero(), clock.clone());
        let (mut x1, mut left1) = (Big::one(), self.on(clock));
        while !left1.is_zero() {
            let (times, left) = left0.divrem(&left1);
            // x0 - times * x1, with one round added to stay above zero
            let x = x0.add(clock).sub(&times.mul_on(&x1, clock)).on(clock);
            (x0, left0) = (x1, left1);
            (x1, left1) = (x, left);
        }
        (left0 == Big::one()).then_some(x0)
    }

    /// Bytes, the highest first, as the standards write them.
    pub fn from_bytes(bytes: &[u8]) -> Big {
        let limb = |piece: &[u8]| {
            piece.iter().fold(0, |sum, &byte| sum << 8 | byte as u64)
        };
        Big::from_limbs(bytes.rchunks(8).map(limb).collect())
    }

    /// Exactly `len` bytes, the highest first, with zeros in front.
    pub fn to_bytes(&self, len: usize) -> Result<Vec<u8>, Error> {
        if self.bits() > 8 * len {
            return Err(Error::TooLarge);
        }
        let byte = |i: usize| (self.limb(i / 8) >> (8 * (i % 8))) as u8;
        Ok((0..len).rev().map(byte).collect())
    }

    /// Reads hexadecimal digits, any number of them.
    pub fn from_hex(text: &str) -> Result<Big, Error> {
        let digits: Option<Vec<u32>> =
            text.chars().map(|c| c.to_digit(16)).collect();
        let digits = digits
            .filter(|d| !d.is_empty())
            .ok_or_else(|| Error::NotANumber(short(text)))?;
        let limb = |piece: &[u32]| {
            piece.iter().fold(0, |sum, &digit| sum << 4 | digit as u64)
        };
        Ok(Big::from_limbs(digits.rchunks(16).map(limb).collect()))
    }

    /// Hexadecimal digits, without zeros in front.
    pub fn to_hex(&self) -> String {
        let Some((top, rest)) = self.limbs.split_last() else {
            return "0".to_string();
        };
        let mut text = format!("{top:x}");
        for limb in rest.iter().rev() {
            text += &format!("{limb:016x}");
        }
        text
    }
}

/// Small numbers print as usual, large ones as shortened hexadecimal.
impl fmt::Display for Big {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        if self.limbs.len() <= 1 {
            write!(f, "{}", self.limb(0))
        } else {
            write!(f, "{}", short(&self.to_hex()))
        }
    }
}

impl Ord for Big {
    /// More limbs is larger. With the same count, the highest limb that
    /// differs decides.
    fn cmp(&self, other: &Big) -> Ordering {
        let size = self.limbs.len().cmp(&other.limbs.len());
        size.then_with(|| self.limbs.iter().rev().cmp(other.limbs.iter().rev()))
    }
}

impl PartialOrd for Big {
    fn partial_cmp(&self, other: &Big) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
