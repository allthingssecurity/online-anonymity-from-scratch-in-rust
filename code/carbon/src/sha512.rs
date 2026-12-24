//! SHA-384: a fingerprint of 48 bytes for data of any length.
//! The rules are in FIPS 180-4, sections 4.1.3, 5.3.4 and 6.5.

/// Where the machine starts: 64 bits each from the square roots of the
/// 9th to 16th primes, 23 to 53. Nobody chose them, so nobody could hide
/// anything in them.
const START: [u64; 8] = [
    0xcbbb9d5dc1059ed8,
    0x629a292a367cd507,
    0x9159015a3070dd17,
    0x152fecd8f70e5939,
    0x67332667ffc00b31,
    0x8eb44a8768581511,
    0xdb0c2e0d64f98fa7,
    0x47b5481dbefa4fa4,
];

/// One number for each of the 80 rounds: 64 bits from the cube roots of
/// the first 80 primes.
const ROUND: [u64; 80] = [
    0x428a2f98d728ae22,
    0x7137449123ef65cd,
    0xb5c0fbcfec4d3b2f,
    0xe9b5dba58189dbbc,
    0x3956c25bf348b538,
    0x59f111f1b605d019,
    0x923f82a4af194f9b,
    0xab1c5ed5da6d8118,
    0xd807aa98a3030242,
    0x12835b0145706fbe,
    0x243185be4ee4b28c,
    0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f,
    0x80deb1fe3b1696b1,
    0x9bdc06a725c71235,
    0xc19bf174cf692694,
    0xe49b69c19ef14ad2,
    0xefbe4786384f25e3,
    0x0fc19dc68b8cd5b5,
    0x240ca1cc77ac9c65,
    0x2de92c6f592b0275,
    0x4a7484aa6ea6e483,
    0x5cb0a9dcbd41fbd4,
    0x76f988da831153b5,
    0x983e5152ee66dfab,
    0xa831c66d2db43210,
    0xb00327c898fb213f,
    0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2,
    0xd5a79147930aa725,
    0x06ca6351e003826f,
    0x142929670a0e6e70,
    0x27b70a8546d22ffc,
    0x2e1b21385c26c926,
    0x4d2c6dfc5ac42aed,
    0x53380d139d95b3df,
    0x650a73548baf63de,
    0x766a0abb3c77b2a8,
    0x81c2c92e47edaee6,
    0x92722c851482353b,
    0xa2bfe8a14cf10364,
    0xa81a664bbc423001,
    0xc24b8b70d0f89791,
    0xc76c51a30654be30,
    0xd192e819d6ef5218,
    0xd69906245565a910,
    0xf40e35855771202a,
    0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8,
    0x1e376c085141ab53,
    0x2748774cdf8eeb99,
    0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63,
    0x4ed8aa4ae3418acb,
    0x5b9cca4f7763e373,
    0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc,
    0x78a5636f43172f60,
    0x84c87814a1f0ab72,
    0x8cc702081a6439ec,
    0x90befffa23631e28,
    0xa4506cebde82bde9,
    0xbef9a3f7b2c67915,
    0xc67178f2e372532b,
    0xca273eceea26619c,
    0xd186b8c721c0c207,
    0xeada7dd6cde0eb1e,
    0xf57d4f7fee6ed178,
    0x06f067aa72176fba,
    0x0a637dc5a2c898a6,
    0x113f9804bef90dae,
    0x1b710b35131c471b,
    0x28db77f523047d84,
    0x32caab7b40c72493,
    0x3c9ebe0a15c9bebc,
    0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6,
    0x597f299cfc657e2a,
    0x5fcb6fab3ad6faec,
    0x6c44198c4a475817,
];

/// The fingerprint of `data`.
pub fn sha384(data: &[u8]) -> [u8; 48] {
    // Fill up to whole blocks of 128 bytes: a 1 bit, zeros, the length.
    let mut filled = data.to_vec();
    filled.push(0x80);
    while filled.len() % 128 != 112 {
        filled.push(0);
    }
    let bits = data.len() as u128 * 8;
    filled.extend_from_slice(&bits.to_be_bytes());

    let mut state = START;
    for block in filled.chunks(128) {
        stir(&mut state, block);
    }
    // SHA-384 gives away six of the eight words.
    let mut out = [0; 48];
    for (bytes, word) in out.chunks_mut(8).zip(state) {
        bytes.copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Stir one block of 128 bytes into the eight words.
fn stir(state: &mut [u64; 8], block: &[u8]) {
    // Stretch the 16 words of the block to 80.
    let mut w = [0u64; 80];
    for (word, bytes) in w.iter_mut().zip(block.chunks(8)) {
        *word = bytes.iter().fold(0, |sum, &byte| sum << 8 | byte as u64);
    }
    for t in 16..80 {
        let (x, y) = (w[t - 15], w[t - 2]);
        let x = x.rotate_right(1) ^ x.rotate_right(8) ^ (x >> 7);
        let y = y.rotate_right(19) ^ y.rotate_right(61) ^ (y >> 6);
        w[t] = add(&[w[t - 16], x, w[t - 7], y]);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for t in 0..80 {
        let turned =
            e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
        let choice = (e & f) ^ (!e & g);
        let one = add(&[h, turned, choice, ROUND[t], w[t]]);
        let turned =
            a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
        let majority = (a & b) ^ (a & c) ^ (b & c);
        let two = add(&[turned, majority]);
        // every word moves one place on
        (h, g, f, e) = (g, f, e, add(&[d, one]));
        (d, c, b, a) = (c, b, a, add(&[one, two]));
    }
    for (old, new) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *old = add(&[*old, new]);
    }
}

/// Add on a clock of 2^64 hours: what does not fit is dropped.
fn add(words: &[u64]) -> u64 {
    words.iter().fold(0, |sum, &word| sum.wrapping_add(word))
}
