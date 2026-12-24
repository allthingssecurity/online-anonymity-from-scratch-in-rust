//! Chapter 3: hashing, padding, blinding, and the forgeries they stop.

use carbon::big::Big;
use carbon::blind::{
    Blinded, Variant, blind, blind_sign, blind_with, finalize, prepare, verify,
};
use carbon::cli;
use carbon::error::Error;
use carbon::hex::{from_hex, to_hex};
use carbon::pss;
use carbon::random::Random;
use carbon::rsa::{PublicKey, SecretKey};
use carbon::sha512::sha384;

const VARIANTS: [Variant; 4] = [
    Variant::PSS_RANDOMIZED,
    Variant::PSSZERO_RANDOMIZED,
    Variant::PSS_DETERMINISTIC,
    Variant::PSSZERO_DETERMINISTIC,
];

fn big(n: u64) -> Big {
    Big::from_u64(n)
}

/// The value after `name = ` in one block of a file of published values.
fn value<'a>(block: &'a str, name: &str) -> &'a str {
    block
        .lines()
        .find_map(|l| l.strip_prefix(name)?.strip_prefix(" ="))
        .unwrap_or_else(|| panic!("no {name}"))
        .trim()
}

/// A slip signed from beginning to end.
fn signed(
    bank: &SecretKey,
    variant: Variant,
    text: &[u8],
    random: &mut Random,
) -> (Vec<u8>, Vec<u8>) {
    let prepared = prepare(variant, text, random).unwrap();
    let Blinded { message, undo } =
        blind(&bank.public, variant, &prepared, random).unwrap();
    let answer = blind_sign(bank, &message).unwrap();
    let signature =
        finalize(&bank.public, variant, &prepared, &answer, &undo).unwrap();
    (prepared, signature)
}

#[test]
fn the_pencil_forgeries() {
    let key = SecretKey::from_primes(&big(3), &big(11), 3).unwrap();
    assert_eq!(key.raw_sign(&big(5)), Ok(big(14)));
    assert_eq!(key.raw_sign(&big(4)), Ok(big(16)));
    // 14 × 16 = 224, which is 26 on the clock, and 26 opens to 20
    assert_eq!(big(14 * 16).on(&key.public.n), big(26));
    assert_eq!(key.public.raw_open(&big(26)), Ok(big(20)));
    // picking the signature first
    assert_eq!(key.public.raw_open(&big(2)), Ok(big(8)));
    assert_eq!(key.public.raw_open(&big(9)), Ok(big(3)));
}

#[test]
fn the_published_hashes() {
    // FIPS 180-2, appendix D, and the empty text
    let long = "abcdefghbcdefghicdefghijdefghijkefghijklfghijklm\
                ghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrs\
                mnopqrstnopqrstu";
    let cases: [(&[u8], &str); 4] = [
        (
            b"",
            "38b060a751ac96384cd9327eb1b1e36a21fdb71114be0743\
             4c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b",
        ),
        (
            b"abc",
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded163\
             1a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
        ),
        (
            long.as_bytes(),
            "09330c33f71147e83d192fc782cd1b4753111b173b3b05d2\
             2fa08086e3b0f712fcc7c71a557e2db966c3e9fa91746039",
        ),
        (
            &vec![b'a'; 1_000_000],
            "9d0e1809716474cb086e834e310a4a1ced149e9c00f24852\
             7972cec5704c2a5b07b8b3dc38ecc4ebae97ddd87f3d8985",
        ),
    ];
    for (data, hash) in cases {
        assert_eq!(to_hex(&sha384(data)), hash);
    }
}

#[test]
fn hashes_of_every_length_up_to_299() {
    // The hash of all 300 hashes, worked out with Python's hashlib.
    let mut all = Vec::new();
    for len in 0..300u32 {
        let data: Vec<u8> = (0..len).map(|i| (i * 7) as u8).collect();
        all.extend_from_slice(&sha384(&data));
    }
    let hash = to_hex(&sha384(&all));
    assert_eq!(
        &hash[..48],
        "cb5c261a5471690f763a4168dfa3c2ee6011f568ecd03e25"
    );
    assert_eq!(
        &hash[48..],
        "a3014563f430c32b8e7d3f10d1c89ed40ee89827b60e354e"
    );
}

#[test]
fn the_four_published_examples() {
    let file = include_str!("data/rfc9474.txt");
    let blocks: Vec<&str> = file.split("\n# A.").skip(1).collect();
    assert_eq!(blocks.len(), 4);
    for (block, variant) in blocks.into_iter().zip(VARIANTS) {
        let bytes = |name: &str| from_hex(value(block, name)).unwrap();
        let number = |name: &str| Big::from_bytes(&bytes(name));
        let bank =
            SecretKey::from_numbers(number("n"), number("e"), number("d"))
                .unwrap();
        let key = &bank.public;
        let prepared = bytes("prepared_msg");
        let mut joined = bytes("msg_prefix");
        assert_eq!(joined.len(), if variant.randomized { 32 } else { 0 });
        joined.extend_from_slice(&bytes("msg"));
        assert_eq!(joined, prepared);
        let salt = bytes("salt");
        assert_eq!(salt.len(), variant.salt_len);
        let padded = pss::encode(&prepared, &salt, key.n.bits() - 1);
        assert_eq!(padded, Ok(bytes("encoded_msg")));

        let undo = number("inv");
        let secret = undo.inverse_on(&key.n).unwrap();
        let blinded = blind_with(key, &prepared, &salt, &secret).unwrap();
        assert_eq!(blinded.message, bytes("blinded_msg"));
        assert_eq!(blinded.undo, undo);
        let answer = blind_sign(&bank, &blinded.message).unwrap();
        assert_eq!(answer, bytes("blind_sig"));
        let signature = finalize(key, variant, &prepared, &answer, &undo);
        assert_eq!(signature, Ok(bytes("sig")));
    }
}

#[test]
fn every_variant_works_and_refuses_the_others() {
    let mut random = Random::seeded(1);
    let bank = SecretKey::generate(1024, &mut random).unwrap();
    let other = SecretKey::generate(1024, &mut random).unwrap();
    for variant in VARIANTS {
        let (prepared, signature) =
            signed(&bank, variant, b"slip 5", &mut random);
        let key = &bank.public;
        assert_eq!(verify(key, variant, &prepared, &signature), Ok(()));
        let refused = Err(Error::BadSignature);
        assert_eq!(verify(key, variant, b"slip 6", &signature), refused);
        assert_eq!(
            verify(&other.public, variant, &prepared, &signature),
            refused
        );
        let salt_len = 48 - variant.salt_len;
        let wrong = Variant {
            salt_len,
            ..variant
        };
        assert_eq!(verify(key, wrong, &prepared, &signature), refused);
        for i in 0..signature.len() {
            let mut changed = signature.clone();
            changed[i] ^= 1;
            assert_eq!(verify(key, variant, &prepared, &changed), refused);
        }
        assert_eq!(
            verify(key, variant, &prepared, &signature[1..]),
            Err(Error::WrongLength)
        );
    }
}

#[test]
fn only_one_variant_repeats_itself() {
    let mut random = Random::seeded(2);
    let bank = SecretKey::generate(1024, &mut random).unwrap();
    for variant in VARIANTS {
        let one = signed(&bank, variant, b"slip 5", &mut random);
        let two = signed(&bank, variant, b"slip 5", &mut random);
        let same = variant == Variant::PSSZERO_DETERMINISTIC;
        assert_eq!(one == two, same);
    }
}

#[test]
fn the_same_slip_never_looks_the_same_to_the_bank() {
    let mut random = Random::seeded(3);
    let bank = SecretKey::generate(1024, &mut random).unwrap();
    let variant = Variant::PSSZERO_DETERMINISTIC;
    let mut envelope = || {
        blind(&bank.public, variant, b"slip 5", &mut random)
            .unwrap()
            .message
    };
    assert_ne!(envelope(), envelope());
}

#[test]
fn products_of_padded_signatures_are_refused() {
    let mut random = Random::seeded(4);
    let bank = SecretKey::generate(1024, &mut random).unwrap();
    let key = &bank.public;
    let variant = Variant::PSSZERO_DETERMINISTIC;
    let [five, four] = [b"5", b"4"].map(|slip| {
        Big::from_bytes(&signed(&bank, variant, slip, &mut random).1)
    });
    let product = five.mul_on(&four, &key.n);
    let bytes = product.to_bytes(key.len_bytes()).unwrap();
    for slip in [&b"20"[..], b"5", b"4", b"54"] {
        let answer = verify(key, variant, slip, &bytes);
        assert_eq!(answer, Err(Error::BadSignature));
    }
}

#[test]
fn padding_notices_every_changed_bit() {
    // lengths with and without spare bits in the first byte
    for bits in [1023, 1024, 1025, 1031] {
        for salt in [&[][..], &[7; 48][..]] {
            let padded = pss::encode(b"slip 5", salt, bits).unwrap();
            assert_eq!(padded.len(), bits.div_ceil(8));
            assert!(Big::from_bytes(&padded).bits() <= bits);
            assert!(pss::matches(b"slip 5", &padded, salt.len(), bits));
            assert!(!pss::matches(b"slip 6", &padded, salt.len(), bits));
            for i in 0..8 * padded.len() {
                let mut changed = padded.clone();
                changed[i / 8] ^= 1 << (i % 8);
                let ok = pss::matches(b"slip 5", &changed, salt.len(), bits);
                assert!(!ok, "bit {i}");
            }
        }
    }
    assert_eq!(pss::encode(b"5", &[0; 48], 776), Err(Error::KeyTooShort));
    assert!(pss::encode(b"5", &[0; 48], 777).is_ok());
}

#[test]
fn wrong_envelopes_and_answers() {
    let mut random = Random::seeded(5);
    let bank = SecretKey::generate(1024, &mut random).unwrap();
    let key = &bank.public;
    let variant = Variant::PSS_RANDOMIZED;
    assert_eq!(blind_sign(&bank, &[1, 2, 3]), Err(Error::WrongLength));
    assert_eq!(blind_sign(&bank, &[0xff; 128]), Err(Error::TooLarge));
    let prepared = prepare(variant, b"slip 5", &mut random).unwrap();
    let blinded = blind(key, variant, &prepared, &mut random).unwrap();
    let answer = blind_sign(&bank, &blinded.message).unwrap();
    let mut changed = answer.clone();
    changed[100] ^= 1;
    let finish = |answer: &[u8], undo: &Big| {
        finalize(key, variant, &prepared, answer, undo)
    };
    assert!(finish(&answer, &blinded.undo).is_ok());
    let bad = Err(Error::BadSignature);
    assert_eq!(finish(&changed, &blinded.undo), bad);
    assert_eq!(finish(&answer, &Big::one()), bad);
    assert_eq!(finish(&answer[1..], &blinded.undo), Err(Error::WrongLength));
    // zero has no undo number
    let zero = blind_with(key, &prepared, &[0; 48], &Big::zero());
    assert_eq!(zero.err(), Some(Error::BlindingFailed));
    let short = SecretKey::generate(512, &mut random).unwrap();
    let refused = blind(&short.public, variant, &prepared, &mut random);
    assert_eq!(refused.err(), Some(Error::KeyTooShort));
}

#[test]
fn the_forged_signature_of_2026() {
    let file = include_str!("data/forged-1024.txt");
    let number = |name: &str| Big::from_hex(value(file, name)).unwrap();
    let key = PublicKey::new(number("n"), number("e")).unwrap();
    assert_eq!(key.n.bits(), 1024);
    assert_eq!(key.raw_open(&number("signature")), Ok(number("target")));
}

#[test]
fn the_commands() {
    let run = |words: &[&str]| {
        let words: Vec<String> = words.iter().map(|w| w.to_string()).collect();
        cli::run(&words).unwrap()
    };
    let text = run(&["envelope", "--bits", "1024", "--seed", "1", "slip 5"]);
    assert!(text.contains("this slip: good"));
    assert!(text.ends_with("one bit changed: the signature is not good"));
    let text = run(&["forge", "--bits", "1024", "--seed", "1"]);
    assert!(text.contains("opens to 20\n"));
    assert!(text.ends_with("on 20: the signature is not good"));
    assert!(run(&["hash", "a", "a"]).ends_with("differ: 0 of 384"));
}
