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
            Error::Usage(text) => write!(f, "{text}"),
        }
    }
}

impl std::error::Error for Error {}
