//! One key stands for one statement: over 18, may vote, one free ride.
//! Whoever holds a slip signed with that key can show the statement,
//! once, and nothing else about themselves.

use std::collections::{BTreeMap, HashSet};

use crate::big::Big;
use crate::blind::{self, PREFIX, Variant};
use crate::error::Error;
use crate::hex::{from_hex, short, to_hex};
use crate::random::Random;
use crate::rsa::{PublicKey, SecretKey};

/// Random bytes in front of the message, and a salt.
const VARIANT: Variant = Variant::PSS_RANDOMIZED;

/// One of the stamps in Ruth's drawer. The key is the statement.
pub struct Stamp {
    key: SecretKey,
    /// How many envelopes it has signed.
    pub signed: usize,
}

impl Stamp {
    pub fn new(random: &mut Random) -> Result<Stamp, Error> {
        let key = SecretKey::generate(2048, random)?;
        Ok(Stamp { key, signed: 0 })
    }

    /// What everybody needs to check the statement.
    pub fn public(&self) -> &PublicKey {
        &self.key.public
    }

    /// Sign one envelope. Ruth decides before this whether she may.
    pub fn press(&mut self, envelope: &[u8]) -> Result<Vec<u8>, Error> {
        let signed = blind::blind_sign(&self.key, envelope)?;
        self.signed += 1;
        Ok(signed)
    }
}

/// A signed slip: 32 random bytes, perhaps some text, a signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Claim {
    slip: Vec<u8>,
    signature: Vec<u8>,
}

impl Claim {
    /// The visitor's side, from the slip to the signature on it.
    pub fn fetch(
        stamp: &mut Stamp,
        text: &str,
        random: &mut Random,
    ) -> Result<Claim, Error> {
        let key = stamp.public().clone();
        let slip = blind::prepare(VARIANT, text.as_bytes(), random)?;
        let sealed = blind::blind(&key, VARIANT, &slip, random)?;
        let answer = stamp.press(&sealed.message)?; // all that Ruth sees
        let signature =
            blind::finalize(&key, VARIANT, &slip, &answer, &sealed.undo)?;
        Ok(Claim { slip, signature })
    }

    /// The random bytes. No two slips have the same ones.
    pub fn number(&self) -> &[u8] {
        &self.slip[..PREFIX]
    }

    /// What the visitor wrote behind them.
    pub fn text(&self) -> &str {
        str::from_utf8(&self.slip[PREFIX..]).unwrap_or("")
    }

    /// The same slip and signature with another text.
    pub fn rewritten(&self, text: &str) -> Claim {
        Claim {
            slip: [self.number(), text.as_bytes()].concat(),
            signature: self.signature.clone(),
        }
    }

    fn to_line(&self) -> String {
        let number = to_hex(self.number());
        format!("{number} {} {}", to_hex(&self.signature), self.text())
    }

    fn from_line(line: &str) -> Result<Claim, Error> {
        let mut parts = line.splitn(3, ' ');
        let mut next = || parts.next().ok_or(BAD_LINE);
        let number = from_hex(next()?)?;
        let signature = from_hex(next()?)?;
        if number.len() != PREFIX {
            return Err(BAD_LINE);
        }
        let slip = [&number, next()?.as_bytes()].concat();
        Ok(Claim { slip, signature })
    }
}

const BAD_LINE: Error = Error::Token("a line that is not a ballot");

/// Whoever takes the slips: the beer tent, a ride, the ballot box.
pub struct Checker {
    key: PublicKey,
    used: HashSet<Vec<u8>>,
}

impl Checker {
    pub fn new(key: &PublicKey) -> Checker {
        Checker {
            key: key.clone(),
            used: HashSet::new(),
        }
    }

    /// Is it signed with the right stamp, and new? Then cross it off.
    pub fn take(&mut self, claim: &Claim) -> Result<(), Error> {
        blind::verify(&self.key, VARIANT, &claim.slip, &claim.signature)?;
        if !self.used.insert(claim.number().to_vec()) {
            return Err(Error::Token("this number was used before"));
        }
        Ok(())
    }
}

/// The bands that play for the prize.
pub const BANDS: [&str; 3] = ["The Kites", "Brass Hats", "Low Tide"];

/// The ballots that were accepted, for everybody to see.
pub struct BallotBox {
    checker: Checker,
    ballots: Vec<Claim>,
}

impl BallotBox {
    pub fn new(key: &PublicKey) -> BallotBox {
        BallotBox {
            checker: Checker::new(key),
            ballots: Vec::new(),
        }
    }

    pub fn put(&mut self, ballot: Claim) -> Result<(), Error> {
        if !BANDS.contains(&ballot.text()) {
            return Err(Error::Token("no such band"));
        }
        self.checker.take(&ballot)?;
        self.ballots.push(ballot);
        Ok(())
    }

    /// One line for each ballot, in the order of the random numbers, so
    /// that the list does not show who came first.
    pub fn to_text(&self) -> String {
        let mut lines: Vec<String> =
            self.ballots.iter().map(Claim::to_line).collect();
        lines.sort();
        lines.join("\n") + "\n"
    }
}

/// Count a published box again. Needs only the file and the public key.
pub fn count(text: &str, key: &PublicKey) -> Result<String, Error> {
    let mut again = BallotBox::new(key);
    let mut votes: BTreeMap<&str, u32> =
        BANDS.iter().map(|band| (*band, 0)).collect();
    let mut refused = Vec::new();
    for (at, line) in text.lines().enumerate() {
        let ballot = Claim::from_line(line);
        let band = line.splitn(3, ' ').nth(2).unwrap_or("");
        match ballot.and_then(|ballot| again.put(ballot)) {
            Ok(()) => *votes.entry(band).or_default() += 1,
            Err(why) => refused.push(format!("line {}: {why}", at + 1)),
        }
    }
    let mut lines = vec![format!("good ballots: {}", again.ballots.len())];
    lines.extend(votes.iter().map(|(b, n)| format!("  {b:<12}{n}")));
    lines.push(format!("refused: {}", refused.len()));
    lines.extend(refused.iter().map(|why| format!("  {why}")));
    Ok(lines.join("\n"))
}

/// One line of the shown runs: what was tried, and what came of it.
fn row(what: &str, result: Result<(), Error>, good: &str) -> String {
    match result {
        Ok(()) => format!("{what:<37}{good}"),
        Err(why) => format!("{what:<37}refused: {why}"),
    }
}

/// An adult at the gate, and then at the beer tent.
pub fn tent(random: &mut Random) -> Result<String, Error> {
    let mut lines = vec![random.describe()];
    let mut adult = Stamp::new(random)?;
    let mut ride = Stamp::new(random)?;
    let mut tent = Checker::new(adult.public());
    let mut slips = Vec::new();
    for _ in 0..4 {
        slips.push(Claim::fetch(&mut adult, "", random)?);
    }
    lines.push(format!("gate: one ID seen, {} signed", adult.signed));
    lines.push("beer tent".to_string());
    for (i, slip) in slips[..2].iter().enumerate() {
        let what = format!("  token {}, number {}", i + 1, name(slip));
        lines.push(row(&what, tent.take(slip), "over 18"));
    }
    let again = tent.take(&slips[0]);
    lines.push(row("  token 1 again", again, "over 18"));
    // a child writes "over 18" and has it signed with the ride stamp
    let child = Claim::fetch(&mut ride, "over 18", random)?;
    let result = tent.take(&child);
    lines.push(row("  \"over 18\", signed as a ride", result, "over 18"));
    // the holder gives token 3 away, and the tent cannot notice
    let lent = slips[2].clone();
    lines.push(row(
        "  token 3, lent to a friend",
        tent.take(&lent),
        "over 18",
    ));
    Ok(lines.join("\n"))
}

/// A child with three rides, and a friend who gets the last one.
pub fn rides(random: &mut Random) -> Result<String, Error> {
    let mut lines = vec![random.describe()];
    let mut ride = Stamp::new(random)?;
    let mut wheel = Checker::new(ride.public());
    let mut slips = Vec::new();
    for _ in 0..3 {
        slips.push(Claim::fetch(&mut ride, "", random)?);
    }
    lines.push(format!("desk: one child ticked, {} signed", ride.signed));
    lines.push("big wheel".to_string());
    for (i, slip) in slips[..2].iter().enumerate() {
        let what = format!("  token {}, number {}", i + 1, name(slip));
        lines.push(row(&what, wheel.take(slip), "one ride"));
    }
    let again = wheel.take(&slips[1]);
    lines.push(row("  token 2 again", again, "one ride"));
    let friend = slips[2].clone();
    lines.push(row(
        "  token 3, from a friend",
        wheel.take(&friend),
        "one ride",
    ));
    Ok(lines.join("\n"))
}

/// What `vote` gives back: the text to show, the box, the public key.
pub struct Vote {
    pub shown: String,
    pub ballots: String,
    pub key: PublicKey,
}

/// Twelve visitors vote, three people cheat, and the desk itself signs
/// `extra` ballots for people who never came.
pub fn vote(extra: u64, random: &mut Random) -> Result<Vote, Error> {
    let mut lines = vec![random.describe()];
    let mut stamp = Stamp::new(random)?;
    let mut ride = Stamp::new(random)?;
    let mut ballots = BallotBox::new(stamp.public());
    let mut first = None;
    for _ in 0..12 {
        let choice = random.below(&Big::from_u64(BANDS.len() as u64))?;
        let band = BANDS[choice.limbs().first().map_or(0, |i| *i as usize)];
        let ballot = Claim::fetch(&mut stamp, band, random)?;
        ballots.put(ballot.clone())?;
        first.get_or_insert(ballot);
    }
    lines.push(format!("desk: {} names ticked and signed", stamp.signed));
    let first = first.ok_or(BAD_LINE)?;
    let theirs =
        format!("first voter: {}, number {}", first.text(), { name(&first) });
    lines.push(theirs);
    lines.push("ballot box".to_string());
    let again = ballots.put(first.clone());
    lines.push(row("  the same ballot again", again, "accepted"));
    let other = BANDS.iter().find(|band| **band != first.text());
    let changed = ballots.put(first.rewritten(other.unwrap_or(&"")));
    lines.push(row("  another band written on it", changed, "accepted"));
    let wrong = Claim::fetch(&mut ride, BANDS[0], random)?;
    let wrong = ballots.put(wrong);
    lines.push(row("  a ballot signed as a ride", wrong, "accepted"));
    for _ in 0..extra {
        let ballot = Claim::fetch(&mut stamp, BANDS[0], random)?;
        let result = ballots.put(ballot);
        lines.push(row("  signed by the desk for nobody", result, "accepted"));
    }
    Ok(Vote {
        shown: lines.join("\n"),
        ballots: ballots.to_text(),
        key: stamp.public().clone(),
    })
}

fn name(claim: &Claim) -> String {
    short(&to_hex(claim.number()))
}
