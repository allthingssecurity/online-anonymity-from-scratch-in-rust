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
            Error::Usage(text) => write!(f, "{text}"),
        }
    }
}

impl std::error::Error for Error {}
