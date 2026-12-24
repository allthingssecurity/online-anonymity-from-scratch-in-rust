//! Coins for a stall that cannot ask the bank. A coin that is spent once
//! hides its buyer's name. Spent twice, it gives the name away.
//!
//! The idea is Chaum, Fiat and Naor's (1988). This simpler form is ours:
//! the bank opens all prepared coins but one, and signs that one.

use std::collections::BTreeMap;

use crate::big::Big;
use crate::blind::{self, Variant};
use crate::error::Error;
use crate::random::Random;
use crate::rsa::{PublicKey, SecretKey};
use crate::sha512::sha384;

/// The slip holds its own 32 random bytes, so none are put in front.
const VARIANT: Variant = Variant::PSS_DETERMINISTIC;

/// 32 bytes: a serial number, a name, or half a name.
pub type Bytes = [u8; 32];

fn draw(random: &mut Random) -> Result<Bytes, Error> {
    let mut bytes = [0; 32];
    bytes.copy_from_slice(&random.bytes(32)?);
    Ok(bytes)
}

/// A name, filled up with zeros so that all names have one length.
pub fn name_bytes(name: &str) -> Result<Bytes, Error> {
    let mut bytes = [0; 32];
    let place = bytes.get_mut(..name.len()).ok_or(Error::WrongLength)?;
    place.copy_from_slice(name.as_bytes());
    Ok(bytes)
}

/// Lay one row of bits over the other: equal bits give 0, others 1.
pub fn xor(a: &Bytes, b: &Bytes) -> Bytes {
    let mut out = *a;
    for (x, y) in out.iter_mut().zip(b) {
        *x ^= y;
    }
    out
}

/// Half a name, and the random bytes that go into its box.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Half {
    pub bytes: Bytes,
    pub filler: Bytes,
}

impl Half {
    /// The closed box: a hash that anybody can compare later.
    pub fn close(&self) -> [u8; 48] {
        sha384(&[self.bytes, self.filler].concat())
    }
}

/// Two halves that make the name together.
#[derive(Clone)]
pub struct Pair {
    pub left: Half,
    pub right: Half,
}

impl Pair {
    pub fn new(name: &Bytes, random: &mut Random) -> Result<Pair, Error> {
        let left = draw(random)?;
        let right = xor(&left, name);
        Ok(Pair {
            left: Half {
                bytes: left,
                filler: draw(random)?,
            },
            right: Half {
                bytes: right,
                filler: draw(random)?,
            },
        })
    }

    pub fn name(&self) -> Bytes {
        xor(&self.left.bytes, &self.right.bytes)
    }
}

/// A coin that the bank has not signed yet, with all its secrets.
#[derive(Clone)]
pub struct Draft {
    serial: Bytes,
    pub pairs: Vec<Pair>,
    salt: Vec<u8>,
    secret: Big,
}

impl Draft {
    pub fn new(
        key: &PublicKey,
        name: &Bytes,
        pairs: usize,
        random: &mut Random,
    ) -> Result<Draft, Error> {
        let limit = key.n.sub(&Big::one());
        Ok(Draft {
            serial: draw(random)?,
            pairs: (0..pairs)
                .map(|_| Pair::new(name, random))
                .collect::<Result<_, _>>()?,
            salt: random.bytes(VARIANT.salt_len)?,
            secret: random.below(&limit)?.add(&Big::one()),
        })
    }

    /// What the bank signs: the serial number and all the closed boxes.
    pub fn slip(&self) -> Vec<u8> {
        let mut slip = self.serial.to_vec();
        for pair in &self.pairs {
            slip.extend(pair.left.close());
            slip.extend(pair.right.close());
        }
        slip
    }

    /// The slip in its envelope. The same secrets give the same envelope.
    pub fn envelope(&self, key: &PublicKey) -> Result<Vec<u8>, Error> {
        let blinded =
            blind::blind_with(key, &self.slip(), &self.salt, &self.secret)?;
        Ok(blinded.message)
    }

    /// Open the signed envelope.
    pub fn finish(self, key: &PublicKey, signed: &[u8]) -> Result<Coin, Error> {
        let slip = self.slip();
        let undo = self.secret.inverse_on(&key.n);
        let undo = undo.ok_or(Error::BlindingFailed)?;
        let signature = blind::finalize(key, VARIANT, &slip, signed, &undo)?;
        Ok(Coin {
            slip,
            signature,
            pairs: self.pairs,
        })
    }
}

/// A visitor's request at the bank, while one envelope stays closed.
pub struct Request {
    name: Bytes,
    pairs: usize,
    envelopes: Vec<Vec<u8>>,
    /// The number of the envelope that nobody will open.
    pub kept: usize,
}

impl Request {
    /// The bank has all the envelopes. Only now does it choose.
    pub fn new(
        name: &Bytes,
        pairs: usize,
        envelopes: Vec<Vec<u8>>,
        random: &mut Random,
    ) -> Result<Request, Error> {
        if envelopes.is_empty() {
            return Err(Error::WrongLength);
        }
        let count = Big::from_u64(envelopes.len() as u64);
        let kept = random.below(&count)?;
        Ok(Request {
            name: *name,
            pairs,
            envelopes,
            kept: kept.limbs().first().map_or(0, |limb| *limb as usize),
        })
    }

    /// Look at the opened drafts: the right name in every pair, and the
    /// very coin that was in the envelope.
    pub fn check(
        &self,
        key: &PublicKey,
        opened: &[Draft],
    ) -> Result<(), Error> {
        if opened.len() + 1 != self.envelopes.len() {
            return Err(Error::WrongLength);
        }
        for draft in opened {
            let right = |pair: &Pair| pair.name() == self.name;
            if draft.pairs.len() != self.pairs || !draft.pairs.iter().all(right)
            {
                return Err(Error::WrongName);
            }
        }
        let mut others = self.envelopes.clone();
        others.remove(self.kept);
        for (draft, envelope) in opened.iter().zip(&others) {
            if draft.envelope(key)? != *envelope {
                return Err(Error::WrongEnvelope);
            }
        }
        Ok(())
    }

    /// If they are as they should be, sign the envelope that stayed closed.
    pub fn sign(
        &self,
        key: &SecretKey,
        opened: &[Draft],
    ) -> Result<Vec<u8>, Error> {
        self.check(&key.public, opened)?;
        blind::blind_sign(key, &self.envelopes[self.kept])
    }
}

/// A signed coin in its owner's wallet, with both halves of every pair.
#[derive(Clone)]
pub struct Coin {
    pub slip: Vec<u8>,
    pub signature: Vec<u8>,
    pairs: Vec<Pair>,
}

/// Which half of a pair a stall wants to see.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    Left,
    Right,
}

/// What a stall asks: its name and fresh random bytes decide the sides.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Question {
    pub stall: String,
    pub random: Bytes,
}

impl Question {
    /// One side for each pair. Anybody can work them out again.
    pub fn sides(&self, slip: &[u8]) -> Vec<Side> {
        let hash =
            sha384(&[slip, self.stall.as_bytes(), &self.random].concat());
        let pairs = slip.len().saturating_sub(32) / 96;
        let bit = |i: usize| hash[i / 8] >> (7 - i % 8) & 1;
        (0..pairs.min(384))
            .map(|i| if bit(i) == 0 { Side::Left } else { Side::Right })
            .collect()
    }
}

impl Coin {
    /// The halves that a question asks for, and no others.
    pub fn answer(&self, question: &Question) -> Vec<Half> {
        let sides = question.sides(&self.slip);
        let pick = |(pair, side): (&Pair, Side)| match side {
            Side::Left => pair.left.clone(),
            Side::Right => pair.right.clone(),
        };
        self.pairs.iter().zip(sides).map(pick).collect()
    }
}

/// What the stall keeps from a sale, and gives to the bank later.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt {
    pub slip: Vec<u8>,
    pub signature: Vec<u8>,
    pub question: Question,
    pub answers: Vec<Half>,
}

impl Receipt {
    /// Is the coin signed, and does every half fit its box?
    pub fn check(&self, key: &PublicKey, pairs: usize) -> Result<(), Error> {
        blind::verify(key, VARIANT, &self.slip, &self.signature)?;
        if self.slip.len() != 32 + 96 * pairs || self.answers.len() != pairs {
            return Err(Error::WrongLength);
        }
        let boxes = self.slip[32..].chunks(96);
        let sides = self.question.sides(&self.slip);
        for ((two, side), half) in boxes.zip(sides).zip(&self.answers) {
            let (left, right) = two.split_at(48);
            let closed = match side {
                Side::Left => left,
                Side::Right => right,
            };
            if half.close() != closed {
                return Err(Error::WrongHalf);
            }
        }
        Ok(())
    }
}

/// A stall without a line to the bank: a public key and its receipts.
pub struct Stall {
    pub name: String,
    pub key: PublicKey,
    pub pairs: usize,
    pub receipts: Vec<Receipt>,
}

impl Stall {
    pub fn sell(
        &mut self,
        coin: &Coin,
        random: &mut Random,
    ) -> Result<(), Error> {
        // The only list that this stall can look at is its own.
        if self.receipts.iter().any(|r| r.slip == coin.slip) {
            return Err(Error::AlreadySpent);
        }
        let question = Question {
            stall: self.name.clone(),
            random: draw(random)?,
        };
        let receipt = Receipt {
            slip: coin.slip.clone(),
            signature: coin.signature.clone(),
            answers: coin.answer(&question),
            question,
        };
        receipt.check(&self.key, self.pairs)?;
        self.receipts.push(receipt);
        Ok(())
    }
}

/// What the bank finds out when a receipt comes in.
#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The first time that this coin comes back.
    New,
    /// The coin was spent before, and its halves make this name.
    SpentTwiceBy(String),
    /// Spent before, but both stalls saw the same halves.
    SpentTwice,
    /// The stall has handed in this receipt already.
    SameReceipt,
}

/// The bank's evening: every receipt, under the coin's slip.
#[derive(Default)]
pub struct Evening {
    seen: BTreeMap<Vec<u8>, Receipt>,
}

impl Evening {
    pub fn hand_in(
        &mut self,
        key: &PublicKey,
        pairs: usize,
        stall: &str,
        receipt: &Receipt,
    ) -> Result<Verdict, Error> {
        receipt.check(key, pairs)?;
        if receipt.question.stall != stall {
            return Err(Error::WrongName);
        }
        let Some(first) = self.seen.get(&receipt.slip) else {
            self.seen.insert(receipt.slip.clone(), receipt.clone());
            return Ok(Verdict::New);
        };
        if first.question == receipt.question {
            return Ok(Verdict::SameReceipt);
        }
        Ok(match first.name_with(receipt) {
            Some(name) => Verdict::SpentTwiceBy(name),
            None => Verdict::SpentTwice,
        })
    }
}

impl Receipt {
    /// Look for a pair of which one stall saw the left half and the other
    /// the right one. Together they are the name.
    pub fn name_with(&self, other: &Receipt) -> Option<String> {
        let mine = self.question.sides(&self.slip);
        let theirs = other.question.sides(&other.slip);
        let at = mine.iter().zip(&theirs).position(|(a, b)| a != b)?;
        let name = xor(&self.answers[at].bytes, &other.answers[at].bytes);
        let text = String::from_utf8_lossy(&name);
        Some(text.trim_end_matches('\0').to_string())
    }
}
