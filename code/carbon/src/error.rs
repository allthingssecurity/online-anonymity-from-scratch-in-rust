//! Everything that can go wrong, in plain sentences.

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The operating system gave no random bytes.
    Random(String),
    /// Text that should have been a number in hexadecimal.
    NotANumber(String),
    /// A file could not be read or written.
    File(String),
    /// A key that cannot work, or a key file with something missing.
    BadKey(String),
    /// A number that does not fit on the key's clock.
    TooLarge,
    /// The key is too short for the padding.
    KeyTooShort,
    /// A signature or an envelope with the wrong number of bytes.
    WrongLength,
    /// The secret number has no undo number. Draw another one.
    BlindingFailed,
    /// The signer's own check of its work went wrong.
    SigningFailed,
    /// Not a signature on this message by this key.
    BadSignature,
    /// There is no key for coins of this value.
    NoSuchValue(u64),
    /// The bank does not know this name.
    NoAccount(String),
    /// Too little money in the account or in the wallet.
    NotEnough,
    /// Coins, price and change do not add up.
    WrongAmount,
    /// This serial number is on the bank's list.
    AlreadySpent,
    /// The halves in an opened coin do not make the buyer's name.
    WrongName,
    /// An opened coin is not the one that was in the envelope.
    WrongEnvelope,
    /// A half that does not fit its closed box.
    WrongHalf,
    /// A message that makes no sense.
    NotUnderstood,
    /// The connection did not work.
    Network(String),
    /// The other side said no, for this reason.
    Refused(String),
    /// Bytes that are not a point on the curve, or the zero point.
    BadPoint,
    /// A proof of sameness that does not hold.
    BadProof,
    /// A web message that could not be sent, or not be read.
    Http(String),
    /// A token that this site or this issuer does not take.
    Token(&'static str),
    /// Words on the command line that carbon does not know.
    Usage(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Error::Random(why) => write!(f, "no random bytes: {why}"),
            Error::NotANumber(text) => write!(f, "not a number: {text}"),
            Error::File(what) => write!(f, "{what}"),
            Error::BadKey(why) => write!(f, "this key cannot work: {why}"),
            Error::TooLarge => write!(f, "the number is too large"),
            Error::KeyTooShort => write!(f, "the key is too short"),
            Error::WrongLength => write!(f, "the length is wrong"),
            Error::BlindingFailed => write!(f, "no undo number: try again"),
            Error::SigningFailed => write!(f, "the signing went wrong"),
            Error::BadSignature => write!(f, "the signature is not good"),
            Error::NoSuchValue(v) => write!(f, "there are no coins of {v}"),
            Error::NoAccount(name) => write!(f, "no account for {name}"),
            Error::NotEnough => write!(f, "there is not enough money"),
            Error::WrongAmount => write!(f, "the amounts do not add up"),
            Error::AlreadySpent => write!(f, "this coin is already spent"),
            Error::WrongName => write!(f, "this is the wrong name"),
            Error::WrongEnvelope => write!(f, "the envelope held another coin"),
            Error::WrongHalf => write!(f, "this half does not fit"),
            Error::NotUnderstood => write!(f, "I don't understand"),
            Error::Network(why) => write!(f, "no connection: {why}"),
            Error::Refused(why) => write!(f, "{why}"),
            Error::BadPoint => write!(f, "not a point on the curve"),
            Error::BadProof => write!(f, "the proof is not good"),
            Error::Http(why) => write!(f, "{why}"),
            Error::Token(why) => write!(f, "{why}"),
            Error::Usage(text) => write!(f, "{text}"),
        }
    }
}

impl std::error::Error for Error {}
