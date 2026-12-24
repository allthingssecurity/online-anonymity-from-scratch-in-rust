//! The bank: accounts, one key for each value, and the list of spent coins.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use crate::blind;
use crate::coin::{Coin, Envelope, Keys, VALUES, number};
use crate::error::Error;
use crate::hex::to_hex;
use crate::random::Random;
use crate::rsa::SecretKey;
use crate::wire;

/// A line in the bank's first list: envelopes signed for an account.
pub struct Sale {
    pub time: u32,
    pub account: String,
    pub envelopes: Vec<Envelope>,
    pub signatures: Vec<Vec<u8>>,
}

/// A line in the second list: coins that a stall handed in.
pub struct Deposit {
    pub time: u32,
    pub stall: String,
    pub price: u64,
    pub coins: Vec<Coin>,
    pub change: Vec<Envelope>,
}

pub struct Bank {
    secret: Vec<(u64, SecretKey)>,
    pub keys: Keys,
    pub accounts: BTreeMap<String, u64>,
    /// The serial number of every coin that has come back.
    spent: BTreeSet<Vec<u8>>,
    pub sales: Vec<Sale>,
    pub deposits: Vec<Deposit>,
    /// Minutes after midnight. Whoever runs the bank sets it.
    pub time: u32,
}

impl Bank {
    /// A bank with new keys, one for each value.
    pub fn new(bits: usize, random: &mut Random) -> Result<Bank, Error> {
        let mut secret = Vec::new();
        for value in VALUES {
            secret.push((value, SecretKey::generate(bits, random)?));
        }
        let public = secret.iter().map(|(v, key)| (*v, key.public.clone()));
        Ok(Bank {
            keys: Keys(public.collect()),
            secret,
            accounts: BTreeMap::new(),
            spent: BTreeSet::new(),
            sales: Vec::new(),
            deposits: Vec::new(),
            time: 0,
        })
    }

    pub fn balance(&self, name: &str) -> Result<u64, Error> {
        let balance = self.accounts.get(name).copied();
        balance.ok_or(Error::NoAccount(name.to_string()))
    }

    /// Sell coins: sign the envelopes and take their value from an account.
    pub fn withdraw(
        &mut self,
        account: &str,
        envelopes: Vec<Envelope>,
    ) -> Result<Vec<Vec<u8>>, Error> {
        // The same envelopes again: our answer got lost. Repeat it, and
        // don't charge twice.
        let seen = |s: &&Sale| s.account == account && s.envelopes == envelopes;
        if let Some(sale) = self.sales.iter().find(seen) {
            return Ok(sale.signatures.clone());
        }
        let balance = self.balance(account)?;
        let total = sum(envelopes.iter().map(|e| e.value))?;
        if total > balance {
            return Err(Error::NotEnough);
        }
        let signatures = self.sign(&envelopes)?;
        self.accounts.insert(account.to_string(), balance - total);
        self.sales.push(Sale {
            time: self.time,
            account: account.to_string(),
            envelopes,
            signatures: signatures.clone(),
        });
        Ok(signatures)
    }

    /// Take coins back: credit the stall with its price, and sign the
    /// envelopes for the change.
    pub fn deposit(
        &mut self,
        stall: &str,
        price: u64,
        coins: Vec<Coin>,
        change: Vec<Envelope>,
    ) -> Result<Vec<Vec<u8>>, Error> {
        let balance = self.balance(stall)?;
        let mut serials = BTreeSet::new();
        for coin in &coins {
            coin.check(&self.keys)?;
            let new = serials.insert(coin.serial.clone());
            if !new || self.spent.contains(&coin.serial) {
                return Err(Error::AlreadySpent);
            }
        }
        let paid = sum(coins.iter().map(|c| c.value))?;
        let back = sum(change.iter().map(|e| e.value))?;
        if price.checked_add(back) != Some(paid) {
            return Err(Error::WrongAmount);
        }
        let signatures = self.sign(&change)?;

        // Every check has passed. From here on nothing can fail.
        self.spent.append(&mut serials);
        self.accounts.insert(stall.to_string(), balance + price);
        self.deposits.push(Deposit {
            time: self.time,
            stall: stall.to_string(),
            price,
            coins,
            change,
        });
        Ok(signatures)
    }

    /// Sign each envelope with the key for its value.
    fn sign(&self, envelopes: &[Envelope]) -> Result<Vec<Vec<u8>>, Error> {
        let mut signatures = Vec::new();
        for envelope in envelopes {
            let (_, key) = self
                .secret
                .iter()
                .find(|(value, _)| *value == envelope.value)
                .ok_or(Error::NoSuchValue(envelope.value))?;
            signatures.push(blind::blind_sign(key, &envelope.blinded)?);
        }
        Ok(signatures)
    }

    /// Answer one line from the network.
    pub fn answer(&mut self, line: &str) -> Result<String, Error> {
        let words: Vec<&str> = line.split_whitespace().collect();
        let signatures = match words[..] {
            ["withdraw", account, ref envelopes @ ..] => {
                self.withdraw(account, parse(envelopes, Envelope::from_text)?)?
            }
            ["deposit", stall, price, ref rest @ ..] => {
                // coins, then a slash, then envelopes for the change
                let mut halves = rest.split(|word| *word == "/");
                let coins = halves.next().unwrap_or(&[]);
                let change = halves.next().unwrap_or(&[]);
                self.deposit(
                    stall,
                    number(price)?,
                    parse(coins, Coin::from_text)?,
                    parse(change, Envelope::from_text)?,
                )?
            }
            _ => return Err(Error::NotUnderstood),
        };
        let texts: Vec<String> = signatures.iter().map(|s| to_hex(s)).collect();
        Ok(texts.join(" "))
    }
}

/// Add up values. A sum too large for a `u64` is an error.
fn sum(mut values: impl Iterator<Item = u64>) -> Result<u64, Error> {
    values
        .try_fold(0, |sum: u64, value| sum.checked_add(value))
        .ok_or(Error::WrongAmount)
}

/// Read every word with the same reader. The first bad one is an error.
fn parse<T>(
    words: &[&str],
    read: fn(&str) -> Result<T, Error>,
) -> Result<Vec<T>, Error> {
    words.iter().map(|word| read(word)).collect()
}

/// Open the bank's counter. Others can still look at the bank's lists.
pub fn open(bank: Bank) -> Result<(Arc<Mutex<Bank>>, SocketAddr), Error> {
    let bank = Arc::new(Mutex::new(bank));
    let inside = Arc::clone(&bank);
    let address = wire::serve(move |line| wire::lock(&inside).answer(line))?;
    Ok((bank, address))
}
