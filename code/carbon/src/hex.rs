//! Bytes as text, two hexadecimal digits for each, and long text cut short.

use crate::error::Error;

/// `[10, 255]` becomes "0aff".
pub fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// "0aff" becomes `[10, 255]`.
pub fn from_hex(text: &str) -> Result<Vec<u8>, Error> {
    let digits: Option<Vec<u8>> = text
        .chars()
        .map(|c| c.to_digit(16).map(|d| d as u8))
        .collect();
    match digits {
        Some(d) if d.len() % 2 == 0 => {
            Ok(d.chunks(2).map(|pair| pair[0] * 16 + pair[1]).collect())
        }
        _ => Err(Error::NotANumber(short(text))),
    }
}

/// The first and last eight characters of a long text: "8f3dc6fb…c80023a9".
pub fn short(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    if chars.len() <= 20 {
        return text.to_string();
    }
    let first: String = chars[..8].iter().collect();
    let last: String = chars[chars.len() - 8..].iter().collect();
    format!("{first}…{last}")
}
