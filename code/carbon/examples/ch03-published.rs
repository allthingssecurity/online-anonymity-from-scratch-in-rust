//! Chapter 3: the four examples of RFC 9474, and the forgery of 2026.

use carbon::big::Big;
use carbon::blind::{Variant, blind_sign, blind_with, finalize};
use carbon::error::Error;
use carbon::hex::from_hex;
use carbon::rsa::{PublicKey, SecretKey};

const VARIANTS: [Variant; 4] = [
    Variant::PSS_RANDOMIZED,
    Variant::PSSZERO_RANDOMIZED,
    Variant::PSS_DETERMINISTIC,
    Variant::PSSZERO_DETERMINISTIC,
];

fn main() -> Result<(), Error> {
    let file = include_str!("../tests/data/rfc9474.txt");
    println!("RFC 9474                envelope  answer  signature");
    for (block, variant) in file.split("\n# A.").skip(1).zip(VARIANTS) {
        let bytes = |name: &str| from_hex(value(block, name));
        let number = |name: &str| Big::from_hex(value(block, name));
        let bank =
            SecretKey::from_numbers(number("n")?, number("e")?, number("d")?)?;
        let key = &bank.public;
        let prepared = bytes("prepared_msg")?;
        // The RFC prints the undo number. The secret is its undo number.
        let undo = number("inv")?;
        let secret = undo.inverse_on(&key.n).ok_or(Error::BlindingFailed)?;

        let ours = blind_with(key, &prepared, &bytes("salt")?, &secret)?;
        let answer = blind_sign(&bank, &ours.message)?;
        let signature = finalize(key, variant, &prepared, &answer, &ours.undo)?;
        let title = block.lines().next().unwrap_or("");
        println!(
            "{:<23} {:<9} {:<7} {}",
            title.replace("RSABSSA-SHA384-", ""),
            same(ours.message == bytes("blinded_msg")?),
            same(answer == bytes("blind_sig")?),
            same(signature == bytes("sig")?),
        );
    }

    let file = include_str!("../tests/data/forged-1024.txt");
    let number = |name: &str| Big::from_hex(value(file, name));
    let key = PublicKey::new(number("n")?, number("e")?)?;
    let opened = key.raw_open(&number("signature")?)?;
    println!("forgery of 2026, a key of {} bits", key.n.bits());
    println!("  published target    {}", number("target")?);
    println!("  signature opens to  {opened}");
    Ok(())
}

fn same(yes: bool) -> &'static str {
    if yes { "same" } else { "DIFFERS" }
}

/// The value after `name =`, which may be empty.
fn value<'a>(block: &'a str, name: &str) -> &'a str {
    block
        .lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(" ="))
        .unwrap_or("")
        .trim()
}
