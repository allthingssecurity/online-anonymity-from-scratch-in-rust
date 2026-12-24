//! The commands: words in, text out.

use std::fs;

use crate::big::Big;
use crate::error::Error;
use crate::pencil;
use crate::prime::smallest_divisor;
use crate::random::Random;
use crate::rsa::{PublicKey, SecretKey};

const USAGE: &str = "use one of:
  carbon pencil [SLIP SECRET]
  carbon split NUMBER
  carbon keygen [--bits N] [--seed N] NAME
  carbon sign NAME.secret NUMBER FILE
  carbon open NAME.public FILE";

/// Run one command and give back what it prints.
pub fn run(words: &[String]) -> Result<String, Error> {
    let mut words = words.to_vec();
    let bits = option(&mut words, "--bits")?;
    let seed = option(&mut words, "--seed")?;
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
