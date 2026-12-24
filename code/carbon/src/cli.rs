//! The commands: words in, text out.

use std::fs;

use crate::big::Big;
use crate::blind::{self, Variant};
use crate::claims;
use crate::crowd;
use crate::error::Error;
use crate::fair;
use crate::field;
use crate::hex::{short, to_hex};
use crate::pencil;
use crate::prime::smallest_divisor;
use crate::random::Random;
use crate::rsa::{PublicKey, SecretKey};
use crate::sha512::sha384;
use crate::small_coins;
use crate::tickets;

const USAGE: &str = "use one of:
  carbon pencil [SLIP SECRET]
  carbon split NUMBER
  carbon keygen [--bits N] [--seed N] NAME
  carbon sign NAME.secret NUMBER FILE
  carbon open NAME.public FILE
  carbon hash TEXT TEXT
  carbon envelope [--bits N] [--seed N] TEXT
  carbon forge [--bits N] [--seed N]
  carbon buy [--seed N]
  carbon fair [--seed N]
  carbon cheat [--seed N]
  carbon twice [--seed N]
  carbon chances [--seed N]
  carbon points [SLIP SECRET]
  carbon smallcoin [--seed N]
  carbon sizes [--seed N]
  carbon marked [--seed N]
  carbon tickets [--seed N]
  carbon site [--port N] [--seed N]
  carbon tent [--seed N]
  carbon vote [--extra N] [--seed N] NAME
  carbon count NAME.box NAME.public
  carbon rides [--seed N]
  carbon crowd [--seed N]
  carbon crowd fairs [--seed N]
  carbon crowd cures [--seed N]
  carbon poster [--seed N]";

/// Run one command and give back what it prints.
pub fn run(words: &[String]) -> Result<String, Error> {
    let mut words = words.to_vec();
    let bits = option(&mut words, "--bits")?;
    let seed = option(&mut words, "--seed")?;
    let port = option(&mut words, "--port")?;
    let extra = option(&mut words, "--extra")?;
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    match words[..] {
        [] => Ok(format!("carbon {}", env!("CARGO_PKG_VERSION"))),
        ["pencil"] => pencil::story(5, 2).map_err(Error::Usage),
        ["pencil", slip, secret] => {
            pencil::story(number(slip)?, number(secret)?).map_err(Error::Usage)
        }
        ["split", n] => split(number(n)?),
        ["keygen", name] => {
            keygen(name, bits.unwrap_or(2048) as usize, &mut source(seed)?)
        }
        ["sign", key, n, file] => sign(key, number(n)?, file),
        ["open", key, file] => open(key, file),
        ["hash", one, two] => Ok(hash(one, two)),
        ["envelope", text] => {
            envelope(text, bits.unwrap_or(2048) as usize, &mut source(seed)?)
        }
        ["forge"] => forge(bits.unwrap_or(2048) as usize, &mut source(seed)?),
        ["buy"] => fair::purchase(&mut source(seed)?),
        ["fair"] => fair::day(&mut source(seed)?),
        ["cheat"] => fair::cheats(&mut source(seed)?),
        ["twice"] => field::twice(&mut source(seed)?),
        ["chances"] => field::chances(&mut source(seed)?),
        ["points"] => Ok(small_coins::points()),
        ["points", slip, secret] => {
            small_coins::story(number(slip)?, number(secret)?)
        }
        ["smallcoin"] => small_coins::coin(&mut source(seed)?),
        ["sizes"] => small_coins::sizes(&mut source(seed)?),
        ["marked"] => small_coins::marked(&mut source(seed)?),
        ["tickets"] => tickets::sale(&mut source(seed)?),
        ["site"] => {
            let port = u16::try_from(port.unwrap_or(8077))
                .map_err(|_| Error::Usage("no such port".to_string()))?;
            tickets::open_site(port, &mut source(seed)?)
        }
        ["tent"] => claims::tent(&mut source(seed)?),
        ["vote", name] => vote(name, extra.unwrap_or(0), &mut source(seed)?),
        ["count", ballots, key] => {
            let key = PublicKey::from_text(&read(key)?)?;
            claims::count(&read(ballots)?, &key)
        }
        ["rides"] => claims::rides(&mut source(seed)?),
        ["crowd"] => crowd::one_fair(&mut source(seed)?),
        // Many fairs, each from a seed of its own: always repeatable.
        ["crowd", "fairs"] => crowd::many_fairs(seed.unwrap_or(1)),
        ["crowd", "cures"] => crowd::cures(seed.unwrap_or(1)),
        ["poster"] => crowd::poster(&mut source(seed)?),
        _ => Err(Error::Usage(USAGE.to_string())),
    }
}

fn split(n: u64) -> Result<String, Error> {
    let (d, tried) = smallest_divisor(n);
    Ok(format!("{n} = {d} × {}\nnumbers tried: {tried}", n / d))
}

fn keygen(
    name: &str,
    bits: usize,
    random: &mut Random,
) -> Result<String, Error> {
    let key = SecretKey::generate(bits, random)?;
    write(&format!("{name}.public"), &key.public.to_text())?;
    write(&format!("{name}.secret"), &key.to_text())?;
    let lines = [
        random.describe(),
        format!("n  {}, {} bits", key.public.n, key.public.n.bits()),
        format!("e  {}", key.public.e),
        "d  only in the secret file".to_string(),
        format!("wrote {name}.public and {name}.secret"),
    ];
    Ok(lines.join("\n"))
}

fn sign(key: &str, n: u64, file: &str) -> Result<String, Error> {
    let key = SecretKey::from_text(&read(key)?)?;
    let signature = key.raw_sign(&Big::from_u64(n))?;
    write(file, &format!("{}\n", signature.to_hex()))?;
    Ok(format!("signature on {n}: {signature}\nwrote {file}"))
}

fn open(key: &str, file: &str) -> Result<String, Error> {
    let key = PublicKey::from_text(&read(key)?)?;
    let signature = Big::from_hex(read(file)?.trim())?;
    let message = key.raw_open(&signature)?;
    Ok(format!("the signature opens to {message}"))
}

/// The hashes of two texts, and how much they differ.
fn hash(one: &str, two: &str) -> String {
    let (a, b) = (sha384(one.as_bytes()), sha384(two.as_bytes()));
    let differ: u32 = a.iter().zip(b).map(|(x, y)| (x ^ y).count_ones()).sum();
    let show =
        |text: &str, hash: &[u8]| format!("{}  {text}", short(&to_hex(hash)));
    format!(
        "{}\n{}\nbits that differ: {differ} of 384",
        show(one, &a),
        show(two, &b)
    )
}

/// One slip, from the visitor to the bank and on to a stall.
fn envelope(
    text: &str,
    bits: usize,
    random: &mut Random,
) -> Result<String, Error> {
    let show = |bytes: &[u8]| short(&to_hex(bytes));
    let variant = Variant::PSS_RANDOMIZED;
    let mut lines = vec![random.describe()];
    let bank = SecretKey::generate(bits, random)?;
    let key = &bank.public;
    lines.push(format!("bank     public key {}, {bits} bits", key.n));

    let prepared = blind::prepare(variant, text.as_bytes(), random)?;
    lines.push(format!("visitor  slip      {}", show(&prepared)));
    let blinded = blind::blind(key, variant, &prepared, random)?;
    lines.push(format!("visitor  sends     {}", show(&blinded.message)));
    let signed = blind::blind_sign(&bank, &blinded.message)?;
    lines.push(format!("bank     returns   {}", show(&signed)));
    let signature =
        blind::finalize(key, variant, &prepared, &signed, &blinded.undo)?;
    lines.push(format!("visitor  signature {}", show(&signature)));

    let verdict =
        |slip: &[u8]| match blind::verify(key, variant, slip, &signature) {
            Ok(()) => "good".to_string(),
            Err(problem) => problem.to_string(),
        };
    lines.push(format!("stall    this slip: {}", verdict(&prepared)));
    let mut changed = prepared.clone();
    if let Some(last) = changed.last_mut() {
        *last ^= 1;
    }
    lines.push(format!("stall    one bit changed: {}", verdict(&changed)));
    Ok(lines.join("\n"))
}

/// Multiply two signatures, first on bare numbers and then on padded ones.
fn forge(bits: usize, random: &mut Random) -> Result<String, Error> {
    let mut lines = vec![random.describe()];
    let bank = SecretKey::generate(bits, random)?;
    let key = &bank.public;

    let five = bank.raw_sign(&Big::from_u64(5))?;
    let four = bank.raw_sign(&Big::from_u64(4))?;
    let forged = five.mul_on(&four, &key.n);
    lines.push("bare numbers: signatures on 5 and 4, multiplied".to_string());
    lines.push(format!("  opens to {}", key.raw_open(&forged)?));

    // No random parts, so that the same slips give the same signatures.
    let variant = Variant::PSSZERO_DETERMINISTIC;
    let mut product = Big::one();
    for slip in ["5", "4"] {
        let blinded = blind::blind(key, variant, slip.as_bytes(), random)?;
        let signed = blind::blind_sign(&bank, &blinded.message)?;
        let signature = blind::finalize(
            key,
            variant,
            slip.as_bytes(),
            &signed,
            &blinded.undo,
        )?;
        product = product.mul_on(&Big::from_bytes(&signature), &key.n);
    }
    lines.push("padded slips: signatures on 5 and 4, multiplied".to_string());
    lines.push(format!("  opens to {}", key.raw_open(&product)?));
    let bytes = product.to_bytes(key.len_bytes())?;
    let verdict = match blind::verify(key, variant, b"20", &bytes) {
        Ok(()) => "good".to_string(),
        Err(problem) => problem.to_string(),
    };
    lines.push(format!("  as a signature on 20: {verdict}"));
    Ok(lines.join("\n"))
}

/// Hold the vote for the best band, and publish the box.
fn vote(name: &str, extra: u64, random: &mut Random) -> Result<String, Error> {
    let vote = claims::vote(extra, random)?;
    write(&format!("{name}.box"), &vote.ballots)?;
    write(&format!("{name}.public"), &vote.key.to_text())?;
    Ok(format!(
        "{}\nwrote {name}.box and {name}.public",
        vote.shown
    ))
}

/// Takes `--name N` out of the words, wherever it stands.
fn option(words: &mut Vec<String>, name: &str) -> Result<Option<u64>, Error> {
    let Some(at) = words.iter().position(|word| word == name) else {
        return Ok(None);
    };
    if at + 1 >= words.len() {
        return Err(Error::Usage(format!("{name} needs a number")));
    }
    let value = number(&words[at + 1])?;
    words.drain(at..at + 2);
    Ok(Some(value))
}

fn source(seed: Option<u64>) -> Result<Random, Error> {
    match seed {
        Some(seed) => Ok(Random::seeded(seed)),
        None => Random::system(),
    }
}

fn number(word: &str) -> Result<u64, Error> {
    word.parse()
        .map_err(|_| Error::NotANumber(word.to_string()))
}

fn read(file: &str) -> Result<String, Error> {
    fs::read_to_string(file)
        .map_err(|e| Error::File(format!("cannot read {file}: {e}")))
}

fn write(file: &str, text: &str) -> Result<(), Error> {
    fs::write(file, text)
        .map_err(|e| Error::File(format!("cannot write {file}: {e}")))
}
