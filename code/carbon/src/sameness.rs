//! The proof that one key was used twice, after legacy NUT-12: once for
//! the bank's public point, and once for the envelope it signed. The
//! usual name is a DLEQ proof.

use crate::big::Big;
use crate::curve::{Curve, Point};
use crate::ecash::{BankKey, cover};
use crate::error::Error;
use crate::hex::to_hex;
use crate::sha256::sha256;

/// Put in front of what the nonce is made from.
const LABEL: &[u8] = b"Cashu_DLEQ_R_v1";

/// The question, which nobody chose, and the bank's answer to it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proof {
    pub question: Big,
    pub answer: Big,
}

/// The question is a hash of the four points: two that hold the nonce,
/// the bank's public point, and the signed envelope.
pub fn question(points: [&Point; 4]) -> Result<Big, Error> {
    let mut text = String::new();
    for point in points {
        text += &to_hex(&point.to_long_bytes()?);
    }
    Ok(Big::from_bytes(&sha256(text.as_bytes())))
}

/// nonce + question × secret, on the clock of all steps.
pub fn answer(curve: &Curve, nonce: &Big, question: &Big, secret: &Big) -> Big {
    question.mul(secret).add(nonce).on(&curve.steps)
}

/// The two sums that anybody can do. They give the bank's first two
/// points back if the answer is right.
pub fn first_points(
    curve: &Curve,
    bank: &Point,
    envelope: &Point,
    signed: &Point,
    proof: &Proof,
) -> [Point; 2] {
    [(&curve.start, bank), (envelope, signed)].map(|(from, to)| {
        curve.sub(
            &curve.times(&proof.answer, from),
            &curve.times(&proof.question, to),
        )
    })
}

/// The bank's part.
pub fn prove(
    curve: &Curve,
    key: &BankKey,
    envelope: &Point,
    signed: &Point,
) -> Result<Proof, Error> {
    let nonce = nonce(curve, key, envelope, signed)?;
    prove_with(curve, key, envelope, signed, &nonce)
}

/// The same with a nonce that is already chosen. Only for showing what
/// goes wrong: two proofs with one nonce give the key away.
pub fn prove_with(
    curve: &Curve,
    key: &BankKey,
    envelope: &Point,
    signed: &Point,
    nonce: &Big,
) -> Result<Proof, Error> {
    let one = curve.times(nonce, &curve.start);
    let two = curve.times(nonce, envelope);
    let question = question([&one, &two, &key.public, signed])?;
    let answer = answer(curve, nonce, &question, key.secret());
    Ok(Proof { question, answer })
}

/// Was the envelope signed with the key behind the point `bank`?
pub fn check(
    curve: &Curve,
    bank: &Point,
    envelope: &Point,
    signed: &Point,
    proof: &Proof,
) -> Result<(), Error> {
    let good = [bank, envelope, signed]
        .iter()
        .all(|point| **point != Point::Zero && curve.contains(point));
    if !good {
        return Err(Error::BadPoint);
    }
    if proof.answer >= curve.steps {
        return Err(Error::BadProof);
    }
    let [one, two] = first_points(curve, bank, envelope, signed, proof);
    match question([&one, &two, bank, signed]) {
        Ok(asked) if asked == proof.question => Ok(()),
        _ => Err(Error::BadProof),
    }
}

/// The same for a finished coin. Whoever has the visitor's secret number
/// can close the envelope again and look at the proof.
pub fn check_coin(
    curve: &Curve,
    bank: &Point,
    slip: &Point,
    signature: &Point,
    secret: &Big,
    proof: &Proof,
) -> Result<(), Error> {
    let envelope = cover(curve, slip, secret);
    let signed = curve.add(signature, &curve.times(secret, bank));
    check(curve, bank, &envelope, &signed, proof)
}

/// The nonce, made from the key and from everything the proof is about.
/// Another envelope gives another nonce, and no dice are thrown.
pub fn nonce(
    curve: &Curve,
    key: &BankKey,
    envelope: &Point,
    signed: &Point,
) -> Result<Big, Error> {
    let mut data = LABEL.to_vec();
    for point in [&key.public, envelope, signed] {
        data.extend(point.to_long_bytes()?);
    }
    let secret = key.secret().to_bytes(32)?;
    for count in 0..=u8::MAX {
        let hash = keyed_hash(&secret, &[&data[..], &[count]].concat());
        let nonce = Big::from_bytes(&hash);
        if !nonce.is_zero() && nonce < curve.steps {
            return Ok(nonce);
        }
    }
    Err(Error::SigningFailed)
}

/// A hash that only the holder of `key` can work out: HMAC with SHA-256,
/// RFC 2104, for keys of up to 64 bytes.
fn keyed_hash(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut block = [0; 64];
    block[..key.len()].copy_from_slice(key);
    let inner = sha256(&[&block.map(|byte| byte ^ 0x36)[..], data].concat());
    sha256(&[&block.map(|byte| byte ^ 0x5c)[..], &inner[..]].concat())
}

/// What a bank can do with a second key. A coin signed with `special`
/// and opened with the usual public point is a little off, and how far
/// it is off leads back to the envelope that the bank saw.
pub fn trace(
    curve: &Curve,
    usual: &BankKey,
    special: &BankKey,
    slip: &Point,
    signature: &Point,
) -> Result<Point, Error> {
    let clock = &curve.steps;
    let apart = special.secret().add(clock).sub(usual.secret());
    let undo = apart.inverse_on(clock).ok_or(Error::BlindingFailed)?;
    let off = curve.sub(signature, &special.sign(curve, slip)?);
    Ok(curve.add(slip, &curve.times(&undo, &off)))
}

/// The bank's secret number, from two proofs that share a nonce.
/// `None` when the two questions are the same.
pub fn key_from_two(curve: &Curve, one: &Proof, two: &Proof) -> Option<Big> {
    let clock = &curve.steps;
    let minus = |u: &Big, v: &Big| u.on(clock).add(clock).sub(&v.on(clock));
    let answers = minus(&one.answer, &two.answer);
    let questions = minus(&one.question, &two.question);
    Some(answers.mul_on(&questions.inverse_on(clock)?, clock))
}
