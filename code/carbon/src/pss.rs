//! PSS: the fixed shape a message is put into before it is signed.
//! The rules are in RFC 8017, sections 9.1 and B.2.1, here with SHA-384.

use crate::error::Error;
use crate::sha512::sha384;

/// Bytes in a SHA-384 hash.
const HASH: usize = 48;
/// The last byte of every padded message.
const LAST: u8 = 0xbc;

/// Pad `message` into a number of at most `bits` binary digits.
pub fn encode(
    message: &[u8],
    salt: &[u8],
    bits: usize,
) -> Result<Vec<u8>, Error> {
    let len = bits.div_ceil(8);
    if len < HASH + salt.len() + 2 {
        return Err(Error::KeyTooShort);
    }
    let seal = seal(message, salt);
    // zeros, a 1 and the salt, hidden under a mask made from the seal
    let mut block = vec![0; len - HASH - 1 - salt.len() - 1];
    block.push(1);
    block.extend_from_slice(salt);
    cover(&mut block, &seal);
    block[0] &= first_byte(bits);
    block.extend_from_slice(&seal);
    block.push(LAST);
    Ok(block)
}

/// Is `padded` the padded form of `message`, with a salt of `salt_len`?
pub fn matches(
    message: &[u8],
    padded: &[u8],
    salt_len: usize,
    bits: usize,
) -> bool {
    let len = bits.div_ceil(8);
    if padded.len() != len || len < HASH + salt_len + 2 {
        return false;
    }
    let (block, rest) = padded.split_at(len - HASH - 1);
    let (seal_found, last) = rest.split_at(HASH);
    if last != [LAST] || block[0] & !first_byte(bits) != 0 {
        return false;
    }
    let mut block = block.to_vec();
    cover(&mut block, seal_found); // the same mask again takes it off
    block[0] &= first_byte(bits);
    let (front, salt) = block.split_at(block.len() - salt_len);
    let (one, zeros) = front.split_last().expect("checked above");
    *one == 1
        && zeros.iter().all(|&byte| byte == 0)
        && seal(message, salt) == *seal_found
}

/// The hash that ties the message and the salt together.
fn seal(message: &[u8], salt: &[u8]) -> [u8; HASH] {
    let mut data = vec![0; 8];
    data.extend_from_slice(&sha384(message));
    data.extend_from_slice(salt);
    sha384(&data)
}

/// Flip the bits of `block` where a mask made from `seed` has a 1. The
/// mask is the hash of the seed and 0, then of the seed and 1, and so on.
fn cover(block: &mut [u8], seed: &[u8]) {
    for (count, piece) in block.chunks_mut(HASH).enumerate() {
        let mut data = seed.to_vec();
        data.extend_from_slice(&(count as u32).to_be_bytes());
        for (byte, mask) in piece.iter_mut().zip(sha384(&data)) {
            *byte ^= mask;
        }
    }
}

/// Which bits of the first byte may be used, so that the whole number
/// stays below 2^bits.
fn first_byte(bits: usize) -> u8 {
    0xff >> (8 * bits.div_ceil(8) - bits)
}
