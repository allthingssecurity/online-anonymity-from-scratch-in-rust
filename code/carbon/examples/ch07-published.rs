//! Chapter 7: the five examples of RFC 9578 for token type 2.

use carbon::big::Big;
use carbon::error::Error;
use carbon::hex::from_hex;
use carbon::pass;
use carbon::rsa::SecretKey;

fn main() -> Result<(), Error> {
    let file = include_str!("../tests/data/rfc9578-type2.txt");
    // One key for all five.
    let number = |name: &str| Big::from_hex(value(file, name));
    let issuer =
        SecretKey::from_numbers(number("n")?, number("e")?, number("d")?)?;
    let key = &issuer.public;

    println!("RFC 9578   key   request  response  token");
    for block in file.split("\n# test vector ").skip(1) {
        let bytes = |name: &str| from_hex(value(block, name));
        let waiting = pass::request_with(
            key,
            &bytes("token_challenge")?,
            &bytes("nonce")?,
            &bytes("salt")?,
            &Big::from_bytes(&bytes("blind")?),
        )?;
        let response = pass::sign(&issuer, &waiting.request)?;
        let token = pass::finish(key, &waiting, &response)?;
        println!(
            "example {}  {}  {}     {}      {}",
            block.lines().next().unwrap_or(""),
            same(pass::encode_key(key)? == bytes("pkI")?),
            same(waiting.request == bytes("token_request")?),
            same(response == bytes("token_response")?),
            same(token == bytes("token")?),
        );
    }
    Ok(())
}

fn same(yes: bool) -> &'static str {
    if yes { "same" } else { "DIFFERS" }
}

/// The value after `name =`.
fn value<'a>(block: &'a str, name: &str) -> &'a str {
    block
        .lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(" ="))
        .unwrap_or("")
        .trim()
}
