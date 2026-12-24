//! A coin: a value, a serial number, and the bank's signature.

use crate::blind::{self, PREFIX, Variant};
use crate::error::Error;
use crate::hex::{from_hex, to_hex};
use crate::rsa::PublicKey;

/// The values there are. The bank has one key for each.
pub const VALUES: [u64; 5] = [1, 2, 4, 8, 16];

/// How coins are signed.
pub const VARIANT: Variant = Variant::PSS_RANDOMIZED;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Coin {
    pub value: u64,
    /// 32 random bytes that the visitor drew.
    pub serial: Vec<u8>,
    pub signature: Vec<u8>,
}

/// A closed envelope, and the value that the coin inside shall have.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope {
    pub value: u64,
    pub blinded: Vec<u8>,
}

/// The bank's public keys, each with its value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Keys(pub Vec<(u64, PublicKey)>);

impl Keys {
    pub fn of(&self, value: u64) -> Result<&PublicKey, Error> {
        self.0
            .iter()
            .find(|(v, _)| *v == value)
            .map(|(_, key)| key)
            .ok_or(Error::NoSuchValue(value))
    }
}

impl Coin {
    /// Did the bank sign this serial number with the key for this value?
    pub fn check(&self, keys: &Keys) -> Result<(), Error> {
        if self.serial.len() != PREFIX {
            return Err(Error::WrongLength);
        }
        let key = keys.of(self.value)?;
        blind::verify(key, VARIANT, &self.serial, &self.signature)
    }

    /// "8:serial:signature", with the bytes in hexadecimal.
    pub fn to_text(&self) -> String {
        let (serial, signature) =
            (to_hex(&self.serial), to_hex(&self.signature));
        format!("{}:{serial}:{signature}", self.value)
    }

    pub fn from_text(text: &str) -> Result<Coin, Error> {
        let parts: Vec<&str> = text.split(':').collect();
        let [value, serial, signature] = parts[..] else {
            return Err(Error::NotUnderstood);
        };
        Ok(Coin {
            value: number(value)?,
            serial: from_hex(serial)?,
            signature: from_hex(signature)?,
        })
    }
}

impl Envelope {
    /// "8:envelope".
    pub fn to_text(&self) -> String {
        format!("{}:{}", self.value, to_hex(&self.blinded))
    }

    pub fn from_text(text: &str) -> Result<Envelope, Error> {
        let (value, blinded) =
            text.split_once(':').ok_or(Error::NotUnderstood)?;
        Ok(Envelope {
            value: number(value)?,
            blinded: from_hex(blinded)?,
        })
    }
}

/// The values that make up an amount, largest first: 13 is 8 + 4 + 1.
pub fn split(mut amount: u64) -> Vec<u64> {
    let mut values = Vec::new();
    for value in VALUES.into_iter().rev() {
        while amount >= value {
            values.push(value);
            amount -= value;
        }
    }
    values
}

/// A whole number out of a message.
pub fn number(word: &str) -> Result<u64, Error> {
    word.parse()
        .map_err(|_| Error::NotANumber(word.to_string()))
}
