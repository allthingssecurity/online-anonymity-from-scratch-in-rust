//! The shown runs of chapter 4: one purchase, one day, and some cheats.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use crate::bank::{self, Bank};
use crate::big::Big;
use crate::coin::{Coin, Envelope, Keys, VALUES};
use crate::error::Error;
use crate::hex::{short, to_hex};
use crate::random::Random;
use crate::rsa::PublicKey;
use crate::stall;
use crate::wallet::Wallet;
use crate::wire::{Phone, Tape, lock};

/// A bank with its counter open, and everything that was said.
struct Fair {
    bank: Arc<Mutex<Bank>>,
    address: SocketAddr,
    keys: Keys,
    tape: Tape,
}

impl Fair {
    fn open(random: &mut Random) -> Result<Fair, Error> {
        let mut bank = Bank::new(2048, random)?;
        for visitor in ["baker", "teacher", "drummer", "gardener"] {
            bank.accounts.insert(visitor.to_string(), 100);
        }
        let keys = bank.keys.clone();
        let (bank, address) = bank::open(bank)?;
        let tape = Tape::default();
        Ok(Fair {
            bank,
            address,
            keys,
            tape,
        })
    }

    fn phone(&self, from: &str, to: &str, address: SocketAddr) -> Phone {
        Phone {
            from: from.to_string(),
            to: to.to_string(),
            address,
            tape: Arc::clone(&self.tape),
        }
    }

    fn bank_phone(&self, from: &str) -> Phone {
        self.phone(from, "bank", self.address)
    }

    /// Open a stall, with an empty account.
    fn stall(&self, name: &str, price: u64) -> Result<SocketAddr, Error> {
        lock(&self.bank).accounts.insert(name.to_string(), 0);
        stall::open(price, self.bank_phone(name))
    }

    fn balance(&self, name: &str) -> Result<u64, Error> {
        lock(&self.bank).balance(name)
    }
}

/// One visitor buys a coin of 8 and spends 5 of it. Prints every message.
pub fn purchase(random: &mut Random) -> Result<String, Error> {
    let mut lines = vec![random.describe()];
    let fair = Fair::open(random)?;
    let lemonade = fair.stall("lemonade", 5)?;
    let mut wallet = Wallet::new("baker", &fair.keys);
    wallet.withdraw(&fair.bank_phone("baker"), 8, random)?;
    wallet.pay(&fair.phone("baker", "lemonade", lemonade), random)?;
    lines.extend(lock(&fair.tape).iter().cloned());
    let coins: Vec<String> =
        wallet.coins.iter().map(|c| c.value.to_string()).collect();
    lines.push(format!("in the wallet: coins of {}", coins.join(" and ")));
    lines.push(format!("baker's account: {}", fair.balance("baker")?));
    lines.push(format!("lemonade's account: {}", fair.balance("lemonade")?));
    Ok(lines.join("\n"))
}

/// Four visitors and two stalls. Prints the bank's lists, and what
/// comparing them gives.
pub fn day(random: &mut Random) -> Result<String, Error> {
    let mut lines = vec![random.describe()];
    let fair = Fair::open(random)?;
    let lemonade = ("lemonade", fair.stall("lemonade", 5)?);
    let books = ("books", fair.stall("books", 8)?);

    let mut wallets = Vec::new();
    let buying = [
        (605, "baker", 13),
        (610, "teacher", 13),
        (620, "drummer", 13),
        (640, "gardener", 16),
    ];
    for (time, name, amount) in buying {
        lock(&fair.bank).time = time;
        let mut wallet = Wallet::new(name, &fair.keys);
        wallet.withdraw(&fair.bank_phone(name), amount, random)?;
        wallets.push(wallet);
    }
    let paying = [
        (665, 2, lemonade),
        (670, 3, lemonade),
        (672, 0, lemonade),
        (690, 2, books),
        (705, 1, lemonade),
        (710, 0, books),
    ];
    for (time, who, (stall, address)) in paying {
        lock(&fair.bank).time = time;
        let wallet = &mut wallets[who];
        let phone = fair.phone(&wallet.owner, stall, address);
        wallet.pay(&phone, random)?;
    }
    let bank = lock(&fair.bank);
    lines.extend(sold(&bank));
    lines.extend(handed_in(&bank));
    lines.extend(compare(&bank)?);
    Ok(lines.join("\n"))
}

fn clock(time: u32) -> String {
    format!("{:02}:{:02}", time / 60, time % 60)
}

fn row(time: u32, name: &str, value: u64, a: &[u8], b: &[u8]) -> String {
    let (time, a, b) = (clock(time), short(&to_hex(a)), short(&to_hex(b)));
    format!("{time}  {name:<8}  {value:>5}  {a}  {b}")
}

fn sold(bank: &Bank) -> Vec<String> {
    let mut lines = vec![
        "SOLD".to_string(),
        "time   account   value  envelope           signed envelope"
            .to_string(),
    ];
    for s in &bank.sales {
        for (e, signed) in s.envelopes.iter().zip(&s.signatures) {
            lines.push(row(s.time, &s.account, e.value, &e.blinded, signed));
        }
    }
    lines
}

fn handed_in(bank: &Bank) -> Vec<String> {
    let mut lines = vec![
        "HANDED IN".to_string(),
        "time   stall     value  serial number      signature".to_string(),
    ];
    for d in &bank.deposits {
        for c in &d.coins {
            lines.push(row(d.time, &d.stall, c.value, &c.serial, &c.signature));
        }
    }
    lines
}

/// Ruth's two questions. Does any number stand in both lists? And which
/// envelope can have held which coin?
fn compare(bank: &Bank) -> Result<Vec<String>, Error> {
    let mut first = BTreeSet::new();
    for sale in &bank.sales {
        first.extend(sale.envelopes.iter().map(|e| &e.blinded));
        first.extend(&sale.signatures);
    }
    let coins: Vec<&Coin> =
        bank.deposits.iter().flat_map(|d| &d.coins).collect();
    let both = coins
        .iter()
        .flat_map(|c| [&c.serial, &c.signature])
        .filter(|number| first.contains(number))
        .count();
    let mut lines = vec![
        "COMPARED".to_string(),
        format!("numbers that stand in both lists: {both}"),
        "value  sold  handed in  pairs  pairs that fit".to_string(),
    ];
    for value in VALUES {
        let key = bank.keys.of(value)?;
        let sold: Vec<(&Envelope, &Vec<u8>)> = bank
            .sales
            .iter()
            .flat_map(|s| s.envelopes.iter().zip(&s.signatures))
            .filter(|(e, _)| e.value == value)
            .collect();
        let back = coins.iter().filter(|c| c.value == value);
        let (mut handed_in, mut fit) = (0, 0);
        for coin in back {
            handed_in += 1;
            for (envelope, signed) in &sold {
                fit += u32::from(fits(key, envelope, signed, coin)?);
            }
        }
        if handed_in == 0 {
            continue;
        }
        let pairs = sold.len() * handed_in;
        lines.push(format!(
            "{value:>5}  {:>4}  {handed_in:>9}  {pairs:>5}  {fit:>14}",
            sold.len()
        ));
    }
    Ok(lines)
}

/// Is there a secret number that puts this coin into this envelope?
pub fn fits(
    key: &PublicKey,
    envelope: &Envelope,
    signed: &[u8],
    coin: &Coin,
) -> Result<bool, Error> {
    let signature = Big::from_bytes(&coin.signature);
    let undo = signature.inverse_on(&key.n).ok_or(Error::BlindingFailed)?;
    // The visitor took the secret out of the signed envelope. So the
    // secret is what the signed envelope has more than the signature.
    let secret = Big::from_bytes(signed).mul_on(&undo, &key.n);
    let slip = key.raw_open(&signature)?;
    let closed = slip.mul_on(&key.raw_open(&secret)?, &key.n);
    Ok(closed == Big::from_bytes(&envelope.blinded))
}

/// Six ways to cheat, or to ask twice, and what the bank says.
pub fn cheats(random: &mut Random) -> Result<String, Error> {
    let mut lines = vec![random.describe()];
    let fair = Fair::open(random)?;
    let lemonade = fair.bank_phone("lemonade");
    let books = fair.bank_phone("books");
    fair.stall("lemonade", 1)?;
    fair.stall("books", 1)?;
    let phone = fair.bank_phone("baker");
    let mut wallet = Wallet::new("baker", &fair.keys);
    wallet.withdraw(&phone, 1, random)?;
    let coin = wallet.coins.remove(0);
    let mut try_it = |what: &str, stall: &Phone, price, coins: &[&Coin]| {
        let texts: Vec<String> = coins.iter().map(|c| c.to_text()).collect();
        let (name, coins) = (&stall.from, texts.join(" "));
        let verdict =
            match stall.ask(&format!("deposit {name} {price} {coins}")) {
                Ok(_) => "paid".to_string(),
                Err(problem) => problem.to_string(),
            };
        lines.push(format!("{what:<36}{verdict}"));
    };

    let made_up = Coin {
        value: 1,
        serial: random.bytes(32)?,
        signature: random.bytes(256)?,
    };
    try_it("a signature made up at home", &lemonade, 1, &[&made_up]);
    let raised = Coin {
        value: 16,
        ..coin.clone()
    };
    try_it("a coin of 1, handed in as 16", &lemonade, 16, &[&raised]);
    let mut changed = coin.clone();
    changed.serial[31] ^= 1;
    try_it("one bit of the serial changed", &lemonade, 1, &[&changed]);
    try_it(
        "the same coin twice in one payment",
        &lemonade,
        2,
        &[&coin, &coin],
    );
    try_it("the coin at the lemonade stall", &lemonade, 1, &[&coin]);
    try_it("the same coin at the book stall", &books, 1, &[&coin]);

    // The same request for a coin, sent twice, as if the answer got lost.
    let before = fair.balance("baker")?;
    let blinded = Big::from_u64(5).to_bytes(256)?;
    let envelope = Envelope { value: 1, blinded };
    let request = format!("withdraw baker {}", envelope.to_text());
    let same = phone.ask(&request)? == phone.ask(&request)?;
    lines.push("one request for a coin, sent twice".to_string());
    lines.push(format!("  the same answer: {same}"));
    lines.push(format!("  charged: {}", before - fair.balance("baker")?));
    Ok(lines.join("\n"))
}
