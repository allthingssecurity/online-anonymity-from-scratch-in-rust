//! Coins on a curve, after the older rules of Cashu (legacy NUT-00).
//!
//! The visitor calls `slip_point`, `cover` and `uncover`. The bank calls
//! `sign` and `check`. Nobody but the bank can call `check`.

use crate::big::Big;
use crate::curve::{Curve, Point};
use crate::error::Error;
use crate::random::Random;
use crate::sha256::sha256;

/// Put in front of every slip, so that a hash made here is of no use in
/// another system.
const LABEL: &[u8] = b"Secp256k1_HashToCurve_Cashu_";

/// What only the bank has, and the point that everybody has.
#[derive(Clone)]
pub struct BankKey {
    secret: Big,
    pub public: Point,
}

impl BankKey {
    pub fn new(curve: &Curve, secret: Big) -> Result<BankKey, Error> {
        if secret.is_zero() || secret >= curve.steps {
            return Err(Error::BadKey("its number is wrong".to_string()));
        }
        let public = curve.times(&secret, &curve.start);
        Ok(BankKey { secret, public })
    }

    pub fn generate(
        curve: &Curve,
        random: &mut Random,
    ) -> Result<BankKey, Error> {
        BankKey::new(curve, secret_number(curve, random)?)
    }

    /// Only the proof of sameness needs the number itself.
    pub(crate) fn secret(&self) -> &Big {
        &self.secret
    }

    /// The bank's part: take `secret` copies of the envelope.
    pub fn sign(
        &self,
        curve: &Curve,
        envelope: &Point,
    ) -> Result<Point, Error> {
        if *envelope == Point::Zero || !curve.contains(envelope) {
            return Err(Error::BadPoint);
        }
        Ok(curve.times(&self.secret, envelope))
    }

    /// Did this key sign this slip? Takes the secret number to answer.
    pub fn check(
        &self,
        curve: &Curve,
        slip: &Point,
        signature: &Point,
    ) -> Result<(), Error> {
        if self.sign(curve, slip)? == *signature {
            Ok(())
        } else {
            Err(Error::BadSignature)
        }
    }
}

/// A number from 1 to the last step before zero.
pub fn secret_number(curve: &Curve, random: &mut Random) -> Result<Big, Error> {
    let limit = curve.steps.sub(&Big::one());
    Ok(random.below(&limit)?.add(&Big::one()))
}

/// The point that belongs to a slip. Hash, and take the hash as an x. If
/// the curve has no such x, count one further and hash again.
pub fn slip_point(curve: &Curve, slip: &[u8]) -> Result<Point, Error> {
    let first = sha256(&[LABEL, slip].concat());
    for count in 0..=u32::MAX {
        let hash = sha256(&[&first[..], &count.to_le_bytes()].concat());
        if let Some(point) = curve.at_x(&Big::from_bytes(&hash)) {
            return Ok(point);
        }
    }
    Err(Error::BadPoint)
}

/// Close the envelope: add `secret` steps to the slip's point.
pub fn cover(curve: &Curve, slip: &Point, secret: &Big) -> Point {
    curve.add(slip, &curve.times(secret, &curve.start))
}

/// Open it: take away `secret` copies of the bank's public point.
pub fn uncover(
    curve: &Curve,
    bank: &Point,
    signed: &Point,
    secret: &Big,
) -> Point {
    curve.sub(signed, &curve.times(secret, bank))
}
