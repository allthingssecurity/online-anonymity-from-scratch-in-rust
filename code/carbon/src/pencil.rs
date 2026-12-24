//! The sums of chapter 1, printed one line at a time.

use crate::small::{inverse, pow};

const CLOCK: u64 = 33;
const EVERYBODY: u64 = 3;
const BANK_ONLY: u64 = 7;

/// "40, which is 7": a number, and its hour when that is different.
fn on_clock(n: u64) -> String {
    if n < CLOCK {
        format!("{n}")
    } else {
        format!("{n}, which is {}", n % CLOCK)
    }
}

/// The whole trick for one slip and one secret number.
pub fn story(slip: u64, secret: u64) -> Result<String, String> {
    if !(1..CLOCK).contains(&slip) || !(1..CLOCK).contains(&secret) {
        return Err(format!("use numbers from 1 to {}", CLOCK - 1));
    }
    let Some(undo) = inverse(secret, CLOCK) else {
        return Err(format!("{secret} has no undo number on this clock"));
    };
    let cover = pow(secret, EVERYBODY, CLOCK);
    let envelope = slip * cover % CLOCK;
    let signed = pow(envelope, BANK_ONLY, CLOCK);
    let signature = signed * undo % CLOCK;
    let opened = pow(signature, EVERYBODY, CLOCK);
    let lines = [
        format!("clock    {CLOCK} hours"),
        format!("visitor  slip {slip}, secret {secret}"),
        format!(
            "visitor  {secret} × {secret} × {secret} = {}",
            on_clock(secret * secret * secret)
        ),
        format!("visitor  {slip} × {cover} = {}", on_clock(slip * cover)),
        format!("bank     sees {envelope}, sends back {signed}"),
        format!("visitor  {signed} × {undo} = {}", on_clock(signed * undo)),
        format!(
            "stall    {signature} × {signature} × {signature} = {}",
            on_clock(signature * signature * signature)
        ),
        format!(
            "stall    slip {slip}: {}",
            if opened == slip {
                "signed by the bank"
            } else {
                "refused"
            }
        ),
    ];
    Ok(lines.join("\n"))
}
