//! What the commands of chapter 6 print.

use crate::big::Big;
use crate::blind::{self, Variant};
use crate::curve::{Curve, Point};
use crate::ecash::{BankKey, cover, secret_number, slip_point, uncover};
use crate::error::Error;
use crate::hex::{short, to_hex};
use crate::random::Random;
use crate::rsa::SecretKey;
use crate::sameness;

/// The bank's secret number on the small curve.
const PENCIL_KEY: u64 = 7;
const VISITORS: u64 = 5;
/// The visitor whose coins the bank wants to know again.
const MARKED: u64 = 3;

/// Every point of the small curve, by the number of steps that lead to it.
pub fn points() -> String {
    let curve = Curve::tiny();
    let mut point = Point::Zero;
    let mut lines = Vec::new();
    for step in 1..=19 {
        point = curve.add(&point, &curve.start);
        lines.push(format!("{step:>2}  {point}"));
    }
    // three columns, so that the list fits on a page
    let row = |i: usize| {
        let cells = [i, i + 7, i + 14].map(|k| lines.get(k));
        let cells = cells.into_iter().flatten();
        cells.map(|cell| format!("{cell:<18}")).collect::<String>()
    };
    let rows: Vec<String> =
        (0..7).map(|i| row(i).trim_end().to_string()).collect();
    rows.join("\n")
}

/// The whole trick on the small curve, for one slip and one secret number.
pub fn story(slip: u64, secret: u64) -> Result<String, Error> {
    let curve = Curve::tiny();
    let bank = BankKey::new(&curve, Big::from_u64(PENCIL_KEY))?;
    let point = curve.at_x(&Big::from_u64(slip)).ok_or_else(|| {
        Error::Usage(format!("no point has x = {slip}: try the next number"))
    })?;
    if !(1..19).contains(&secret) {
        return Err(Error::Usage("the secret is from 1 to 18".to_string()));
    }
    let secret = Big::from_u64(secret);
    let hidden = curve.times(&secret, &curve.start);
    let envelope = cover(&curve, &point, &secret);
    if envelope == Point::Zero {
        let why = "this secret gives the zero point: take another one";
        return Err(Error::Usage(why.to_string()));
    }
    let signed = bank.sign(&curve, &envelope)?;
    let copies = curve.times(&secret, &bank.public);
    let signature = uncover(&curve, &bank.public, &signed, &secret);
    let verdict = match bank.check(&curve, &point, &signature) {
        Ok(()) => "signed by this bank".to_string(),
        Err(problem) => problem.to_string(),
    };
    let lines = [
        format!("bank     public point {}", bank.public),
        format!("visitor  slip {slip} is the point {point}"),
        format!("visitor  {secret} × {} = {hidden}", curve.start),
        format!("visitor  {point} + {hidden} = {envelope}"),
        format!("bank     sees {envelope}, sends back {signed}"),
        format!("visitor  {secret} × {} = {copies}", bank.public),
        format!("visitor  {signed} − {copies} = {signature}"),
        format!(
            "bank     {PENCIL_KEY} × {point} = {}",
            bank.sign(&curve, &point)?
        ),
        format!("bank     slip {slip}: {verdict}"),
    ];
    Ok(lines.join("\n"))
}

/// One coin of full size, from the visitor to the bank and back.
pub fn coin(random: &mut Random) -> Result<String, Error> {
    let curve = Curve::secp256k1();
    let mut lines = vec![random.describe()];
    let bank = BankKey::generate(&curve, random)?;
    lines.push(format!("bank     public point {}", show(&bank.public)?));

    let serial = random.bytes(32)?;
    lines.push(format!("visitor  slip         {}", short(&to_hex(&serial))));
    let slip = slip_point(&curve, &serial)?;
    lines.push(format!("visitor  its point    {}", show(&slip)?));
    let secret = secret_number(&curve, random)?;
    let envelope = cover(&curve, &slip, &secret);
    lines.push(format!("visitor  sends        {}", show(&envelope)?));
    let signed = bank.sign(&curve, &envelope)?;
    lines.push(format!("bank     returns      {}", show(&signed)?));
    let signature = uncover(&curve, &bank.public, &signed, &secret);
    lines.push(format!("visitor  signature    {}", show(&signature)?));

    let verdict = |serial: &[u8]| {
        let slip = slip_point(&curve, serial)?;
        Ok(match bank.check(&curve, &slip, &signature) {
            Ok(()) => "good".to_string(),
            Err(problem) => problem.to_string(),
        })
    };
    lines.push(format!("bank     this slip: {}", verdict(&serial)?));
    let mut changed = serial.clone();
    changed[31] ^= 1;
    lines.push(format!("bank     one bit changed: {}", verdict(&changed)?));
    Ok(lines.join("\n"))
}

/// Make one coin of each kind and count its bytes.
pub fn sizes(random: &mut Random) -> Result<String, Error> {
    let serial = random.bytes(32)?;

    let bank = SecretKey::generate(2048, random)?;
    let key = &bank.public;
    // The serial number is random already, so nothing goes in front.
    let variant = Variant::PSS_DETERMINISTIC;
    let closed = blind::blind(key, variant, &serial, random)?;
    let signed = blind::blind_sign(&bank, &closed.message)?;
    let rsa = blind::finalize(key, variant, &serial, &signed, &closed.undo)?;

    let curve = Curve::secp256k1();
    let bank = BankKey::generate(&curve, random)?;
    let secret = secret_number(&curve, random)?;
    let envelope = cover(&curve, &slip_point(&curve, &serial)?, &secret);
    let signed = bank.sign(&curve, &envelope)?;
    let small = uncover(&curve, &bank.public, &signed, &secret).to_bytes()?;

    let row = |name: &str, one: usize, two: usize| {
        format!("{name:<14} {one:>9} {two:>10}")
    };
    let lines = [
        random.describe(),
        "bytes           RSA 2048  secp256k1".to_string(),
        row("serial number", serial.len(), serial.len()),
        row("signature", rsa.len(), small.len()),
        row("coin", serial.len() + rsa.len(), serial.len() + small.len()),
        row("envelope", closed.message.len(), envelope.to_bytes()?.len()),
    ];
    Ok(lines.join("\n"))
}

/// A bank that signs one visitor's envelopes with a key of its own.
pub fn marked(random: &mut Random) -> Result<String, Error> {
    let curve = Curve::secp256k1();
    let mut lines = vec![random.describe()];
    let usual = BankKey::generate(&curve, random)?;
    let special = BankKey::generate(&curve, random)?;
    lines.push(format!("board      public point {}", show(&usual.public)?));

    let mut sold = Vec::new();
    let mut coins = Vec::new();
    for visitor in 1..=VISITORS {
        let slip = slip_point(&curve, &random.bytes(32)?)?;
        let secret = secret_number(&curve, random)?;
        let envelope = cover(&curve, &slip, &secret);
        let key = if visitor == MARKED { &special } else { &usual };
        let signed = key.sign(&curve, &envelope)?;
        let proof = sameness::prove(&curve, key, &envelope, &signed)?;
        // The visitor holds the proof against the point on the board.
        let board = &usual.public;
        let verdict =
            match sameness::check(&curve, board, &envelope, &signed, &proof) {
                Ok(()) => "the proof is good".to_string(),
                Err(problem) => problem.to_string(),
            };
        lines.push(format!("visitor {visitor}  {verdict}"));
        // This time every visitor takes the coin, whatever the proof says.
        coins.push((slip, uncover(&curve, board, &signed, &secret)));
        sold.push((visitor, envelope));
    }

    // The coins come back in another order, without a name.
    while !coins.is_empty() {
        let at = random.below(&Big::from_u64(coins.len() as u64))?;
        let at = at.limbs().first().map_or(0, |&n| n as usize);
        let (slip, signature) = coins.swap_remove(at);
        let words = if usual.check(&curve, &slip, &signature).is_ok() {
            "the usual key, nobody in particular".to_string()
        } else {
            let envelope =
                sameness::trace(&curve, &usual, &special, &slip, &signature)?;
            match sold.iter().find(|(_, seen)| *seen == envelope) {
                Some((visitor, _)) => {
                    format!("MARKED, sold to visitor {visitor}")
                }
                None => "refused".to_string(),
            }
        };
        lines.push(format!("coin back  {words}"));
    }
    Ok(lines.join("\n"))
}

fn show(point: &Point) -> Result<String, Error> {
    Ok(short(&to_hex(&point.to_bytes()?)))
}
