//! Chapter 6: the published values of the older Cashu coin.

use carbon::big::Big;
use carbon::curve::{Curve, Point};
use carbon::ecash::{BankKey, cover, slip_point};
use carbon::error::Error;
use carbon::hex::from_hex;
use carbon::sameness::{Proof, check, check_coin, prove, question};

fn main() -> Result<(), Error> {
    let curve = Curve::secp256k1();
    let point = |block: &str, name: &str| {
        Point::from_bytes(&curve, &from_hex(value(block, name))?)
    };
    let number = |block: &str, name: &str| Big::from_hex(value(block, name));
    let proof = |block: &str| {
        Ok::<Proof, Error>(Proof {
            question: number(block, "e")?,
            answer: number(block, "s")?,
        })
    };

    println!("coins, legacy NUT-00");
    let file = include_str!("../tests/data/cashu-nut00.txt");
    for block in file.split("\n# ").skip(1) {
        let title = block.lines().next().unwrap_or("");
        let good = if title.starts_with("hash") {
            let ours = slip_point(&curve, &from_hex(value(block, "message"))?)?;
            ours == point(block, "point")?
        } else if title.starts_with("blinded message") {
            let slip = slip_point(&curve, &from_hex(value(block, "x"))?)?;
            cover(&curve, &slip, &number(block, "r")?) == point(block, "B_")?
        } else {
            let key = BankKey::new(&curve, number(block, "k")?)?;
            key.sign(&curve, &point(block, "B_")?)? == point(block, "C_")?
        };
        println!("  {title:<27} {}", same(good));
    }

    println!("proofs, legacy NUT-12");
    let file = include_str!("../tests/data/cashu-nut12.txt");
    for block in file.split("\n# ").skip(1) {
        let title = block.lines().next().unwrap_or("");
        let good = match title {
            "hash_e" => {
                let points = [
                    &point(block, "R1")?,
                    &point(block, "R2")?,
                    &point(block, "K")?,
                    &point(block, "C_")?,
                ];
                question(points)? == number(block, "hash")?
            }
            "deterministic nonce" => {
                let key = BankKey::new(&curve, number(block, "a")?)?;
                let envelope = point(block, "B_")?;
                let signed = point(block, "C_")?;
                key.public == point(block, "A")?
                    && prove(&curve, &key, &envelope, &signed)? == proof(block)?
            }
            "proof on a coin" => {
                // The text is hashed, not the bytes that it spells.
                let slip =
                    slip_point(&curve, value(block, "secret").as_bytes())?;
                check_coin(
                    &curve,
                    &point(block, "A")?,
                    &slip,
                    &point(block, "C")?,
                    &number(block, "r")?,
                    &proof(block)?,
                )
                .is_ok()
            }
            _ => check(
                &curve,
                &point(block, "A")?,
                &point(block, "B_")?,
                &point(block, "C_")?,
                &proof(block)?,
            )
            .is_ok(),
        };
        println!("  {title:<27} {}", same(good));
    }
    Ok(())
}

fn same(yes: bool) -> &'static str {
    if yes { "as published" } else { "DIFFERS" }
}

/// The value after `name = `.
fn value<'a>(block: &'a str, name: &str) -> &'a str {
    block
        .lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(" = "))
        .unwrap_or("")
        .trim()
}
