//! Bytes as text that can stand in a web header: base64url, RFC 4648.

use crate::error::Error;

/// One character for each number from 0 to 63.
const LETTERS: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Three bytes become four characters. `=` fills up the last four.
pub fn encode(bytes: &[u8]) -> String {
    let mut text = String::new();
    for three in bytes.chunks(3) {
        let byte = |i: usize| three.get(i).copied().unwrap_or(0) as usize;
        let bits = byte(0) << 16 | byte(1) << 8 | byte(2);
        for i in 0..4 {
            if i <= three.len() {
                text.push(LETTERS[bits >> (18 - 6 * i) & 63] as char);
            } else {
                text.push('=');
            }
        }
    }
    text
}

/// Four characters become three bytes again.
pub fn decode(text: &str) -> Result<Vec<u8>, Error> {
    let bad = || Error::Http("this is not base64url".to_string());
    if !text.len().is_multiple_of(4) {
        return Err(bad());
    }
    let letters = text.trim_end_matches('=');
    let mut bytes = Vec::new();
    for four in letters.as_bytes().chunks(4) {
        let mut bits = 0;
        for letter in four {
            let six = LETTERS.iter().position(|l| l == letter);
            bits = bits << 6 | six.ok_or_else(bad)?;
        }
        bits <<= 6 * (4 - four.len());
        let three = [(bits >> 16) as u8, (bits >> 8) as u8, bits as u8];
        bytes.extend_from_slice(&three[..four.len() * 3 / 4]);
    }
    // One form only for each value: writing it again gives the same text.
    if encode(&bytes) != text {
        return Err(bad());
    }
    Ok(bytes)
}
