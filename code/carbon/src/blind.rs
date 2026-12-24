//! Blind RSA signatures as RFC 9474 lays them down.
//!
//! The visitor calls `prepare`, `blind` and `finalize`. The bank calls
//! `blind_sign`. Anybody calls `verify`.

use crate::big::Big;
use crate::error::Error;
use crate::pss;
use crate::random::Random;
use crate::rsa::{PublicKey, SecretKey};

/// Random bytes that `prepare` puts in front of a message.
pub const PREFIX: usize = 32;

/// The choices that RFC 9474 leaves open. They make four variants.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Variant {
    /// Does `prepare` put random bytes in front?
    pub randomized: bool,
    /// Length of the salt: 48 bytes, or none.
    pub salt_len: usize,
}

impl Variant {
    /// RSABSSA-SHA384-PSS-Randomized: the one to use when in doubt.
    pub const PSS_RANDOMIZED: Variant = Variant::new(true, 48);
    /// RSABSSA-SHA384-PSSZERO-Randomized.
    pub const PSSZERO_RANDOMIZED: Variant = Variant::new(true, 0);
    /// RSABSSA-SHA384-PSS-Deterministic.
    pub const PSS_DETERMINISTIC: Variant = Variant::new(false, 48);
    /// RSABSSA-SHA384-PSSZERO-Deterministic.
    pub const PSSZERO_DETERMINISTIC: Variant = Variant::new(false, 0);

    const fn new(randomized: bool, salt_len: usize) -> Variant {
        Variant {
            randomized,
            salt_len,
        }
    }
}

/// What `blind` gives the visitor.
pub struct Blinded {
    /// Goes to the bank: the closed envelope.
    pub message: Vec<u8>,
    /// Stays with the visitor: the undo number that opens it.
    pub undo: Big,
}

/// The message in the form that is signed. Keep it: `finalize` and
/// `verify` need it again.
pub fn prepare(
    variant: Variant,
    message: &[u8],
    random: &mut Random,
) -> Result<Vec<u8>, Error> {
    let mut prepared = Vec::new();
    if variant.randomized {
        prepared = random.bytes(PREFIX)?;
    }
    prepared.extend_from_slice(message);
    Ok(prepared)
}

/// Pad the message and close the envelope.
pub fn blind(
    key: &PublicKey,
    variant: Variant,
    prepared: &[u8],
    random: &mut Random,
) -> Result<Blinded, Error> {
    let salt = random.bytes(variant.salt_len)?;
    // from 1 to n - 1
    let limit = key.n.sub(&Big::one());
    let secret = random.below(&limit)?.add(&Big::one());
    blind_with(key, prepared, &salt, &secret)
}

/// The same with a salt and a secret number that are already chosen.
/// Only for checking published examples: never use a secret twice.
pub fn blind_with(
    key: &PublicKey,
    prepared: &[u8],
    salt: &[u8],
    secret: &Big,
) -> Result<Blinded, Error> {
    let padded = pss::encode(prepared, salt, key.n.bits() - 1)?;
    let slip = Big::from_bytes(&padded);
    if slip.inverse_on(&key.n).is_none() {
        return Err(Error::BadKey("it shares a divisor".to_string()));
    }
    let undo = secret.inverse_on(&key.n).ok_or(Error::BlindingFailed)?;
    let cover = key.raw_open(secret)?;
    let envelope = slip.mul_on(&cover, &key.n);
    Ok(Blinded {
        message: envelope.to_bytes(key.len_bytes())?,
        undo,
    })
}

/// The bank's part: sign the envelope, and check the result before it
/// leaves the bank.
pub fn blind_sign(key: &SecretKey, blinded: &[u8]) -> Result<Vec<u8>, Error> {
    if blinded.len() != key.public.len_bytes() {
        return Err(Error::WrongLength);
    }
    let envelope = Big::from_bytes(blinded);
    let signed = key.raw_sign(&envelope)?;
    if key.public.raw_open(&signed)? != envelope {
        return Err(Error::SigningFailed);
    }
    signed.to_bytes(key.public.len_bytes())
}

/// Open the envelope: the signature on the message is inside.
pub fn finalize(
    key: &PublicKey,
    variant: Variant,
    prepared: &[u8],
    blind_signature: &[u8],
    undo: &Big,
) -> Result<Vec<u8>, Error> {
    if blind_signature.len() != key.len_bytes() {
        return Err(Error::WrongLength);
    }
    let signed = Big::from_bytes(blind_signature);
    let signature = signed.mul_on(undo, &key.n).to_bytes(key.len_bytes())?;
    verify(key, variant, prepared, &signature)?;
    Ok(signature)
}

/// Is this the signer's signature on the prepared message?
pub fn verify(
    key: &PublicKey,
    variant: Variant,
    prepared: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    if signature.len() != key.len_bytes() {
        return Err(Error::WrongLength);
    }
    let bits = key.n.bits() - 1;
    let good = key
        .raw_open(&Big::from_bytes(signature))
        .and_then(|opened| opened.to_bytes(bits.div_ceil(8)))
        .is_ok_and(|padded| {
            pss::matches(prepared, &padded, variant.salt_len, bits)
        });
    if good {
        Ok(())
    } else {
        Err(Error::BadSignature)
    }
}
