//! The shown runs of chapter 5: a coin spent twice at the far end of the
//! field, and how often such a cheat is caught.

use crate::error::Error;
use crate::hex::{short, to_hex};
use crate::offline::{
    Coin, Draft, Evening, Question, Receipt, Request, Side, Stall, Verdict,
    name_bytes,
};
use crate::random::Random;
use crate::rsa::{PublicKey, SecretKey};

/// How many coins a visitor prepares for each one that is signed.
const DRAFTS: usize = 20;
const PAIRS: usize = 5;

/// All of a withdrawal: prepare, send, open all but one, have it signed.
pub fn withdraw(
    bank: &SecretKey,
    name: &str,
    pairs: usize,
    drafts: usize,
    random: &mut Random,
) -> Result<(usize, Coin), Error> {
    let (key, name) = (&bank.public, name_bytes(name)?);
    let mut prepared = Vec::new();
    let mut envelopes = Vec::new();
    for _ in 0..drafts {
        let draft = Draft::new(key, &name, pairs, random)?;
        envelopes.push(draft.envelope(key)?);
        prepared.push(draft);
    }
    // The bank names one envelope. The visitor opens the others.
    let request = Request::new(&name, pairs, envelopes, random)?;
    let closed = prepared.remove(request.kept);
    let signed = request.sign(bank, &prepared)?;
    Ok((request.kept, closed.finish(key, &signed)?))
}

fn stall(name: &str, key: &PublicKey, pairs: usize) -> Stall {
    Stall {
        name: name.to_string(),
        key: key.clone(),
        pairs,
        receipts: Vec::new(),
    }
}

/// One coin, two stalls, and the bank in the evening.
pub fn twice(random: &mut Random) -> Result<String, Error> {
    let mut lines = vec![random.describe()];
    let bank = SecretKey::generate(2048, random)?;
    let (kept, coin) = withdraw(&bank, "baker", PAIRS, DRAFTS, random)?;
    lines.push(format!("baker     prepares {DRAFTS} coins"));
    lines.push(format!(
        "bank      opens {}, signs number {} unopened",
        DRAFTS - 1,
        kept + 1
    ));
    let key = &bank.public;
    let mut evening = Evening::default();
    let mut receipts = Vec::new();
    for name in ["lemonade", "books"] {
        let mut stall = stall(name, key, PAIRS);
        stall.sell(&coin, random)?;
        lines.push(format!("{name:<8}  the coin is good, sold"));
        receipts.append(&mut stall.receipts);
    }
    lines.push("pair  lemonade saw             books saw".to_string());
    for i in 0..PAIRS {
        let (a, b) = (shown(&receipts[0], i), shown(&receipts[1], i));
        let line = format!("{:>4}  {a:<23}  {b}", i + 1);
        lines.push(line.trim_end().to_string());
    }
    for receipt in &receipts {
        let stall = &receipt.question.stall;
        let verdict = match evening.hand_in(key, PAIRS, stall, receipt)? {
            Verdict::New => "a new coin".to_string(),
            Verdict::SpentTwiceBy(name) => format!("spent twice by: {name}"),
            Verdict::SpentTwice => "spent twice, no name".to_string(),
            Verdict::SameReceipt => "the same receipt again".to_string(),
        };
        lines.push(format!("bank      from {stall}: {verdict}"));
    }
    Ok(lines.join("\n"))
}

fn shown(receipt: &Receipt, pair: usize) -> String {
    let side = match receipt.question.sides(&receipt.slip)[pair] {
        Side::Left => "left ",
        Side::Right => "right",
    };
    format!("{side} {}", short(&to_hex(&receipt.answers[pair].bytes)))
}

/// Many cheats of two kinds, beside what the arithmetic expects.
pub fn chances(random: &mut Random) -> Result<String, Error> {
    let mut lines = vec![random.describe()];
    let bank = SecretKey::generate(2048, random)?;
    const SPENT: u32 = 10_000;
    lines.push(format!("a coin spent at two stalls, {SPENT} times"));
    lines.push("pairs  no name found  expected".to_string());
    for pairs in [1, 2, 5, 10] {
        let (_, coin) = withdraw(&bank, "baker", pairs, 2, random)?;
        let mut silent = 0;
        for _ in 0..SPENT {
            silent += u32::from(!caught(&coin, random)?);
        }
        let expected = f64::from(SPENT) / 2f64.powi(pairs as i32);
        lines.push(format!("{pairs:>5}  {silent:>13}  {expected:>8.1}"));
    }
    const ASKED: u32 = 1_000;
    lines.push(format!("one coin with a false name, {ASKED} times"));
    lines.push("prepared  signed  expected".to_string());
    for drafts in [2, 5, 10, 20] {
        let signed = lies(&bank.public, drafts, ASKED, random)?;
        let expected = f64::from(ASKED) / drafts as f64;
        lines.push(format!("{drafts:>8}  {signed:>6}  {expected:>8.1}"));
    }
    Ok(lines.join("\n"))
}

/// Spend a coin at two stalls. Do their halves give a name?
fn caught(coin: &Coin, random: &mut Random) -> Result<bool, Error> {
    let mut receipts = Vec::new();
    for stall in ["lemonade", "books"] {
        let mut bytes = [0; 32];
        bytes.copy_from_slice(&random.bytes(32)?);
        let question = Question {
            stall: stall.to_string(),
            random: bytes,
        };
        receipts.push(Receipt {
            slip: coin.slip.clone(),
            signature: coin.signature.clone(),
            answers: coin.answer(&question),
            question,
        });
    }
    let name = receipts[0].name_with(&receipts[1]);
    Ok(name.as_deref() == Some("baker"))
}

/// The baker puts another name into one draft, and hopes that this is
/// the one that stays closed. How often would the bank sign it?
fn lies(
    key: &PublicKey,
    drafts: usize,
    times: u32,
    random: &mut Random,
) -> Result<u32, Error> {
    let name = name_bytes("baker")?;
    let mut prepared = Vec::new();
    for _ in 1..drafts {
        prepared.push(Draft::new(key, &name, PAIRS, random)?);
    }
    let false_name = name_bytes("nobody")?;
    prepared.push(Draft::new(key, &false_name, PAIRS, random)?);
    let envelopes = prepared.iter().map(|draft| draft.envelope(key));
    let envelopes = envelopes.collect::<Result<Vec<_>, _>>()?;
    let mut signed = 0;
    for _ in 0..times {
        let request = Request::new(&name, PAIRS, envelopes.clone(), random)?;
        let mut opened = prepared.clone();
        opened.remove(request.kept);
        match request.check(key, &opened) {
            Ok(()) => signed += 1,
            Err(Error::WrongName) => (),
            Err(problem) => return Err(problem),
        }
    }
    Ok(signed)
}
