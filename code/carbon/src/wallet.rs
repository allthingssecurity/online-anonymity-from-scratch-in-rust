//! A visitor's wallet: buys coins, keeps them, and pays with them.

use crate::big::Big;
use crate::blind::{self, Blinded};
use crate::coin::{Coin, Envelope, Keys, VARIANT, number, split};
use crate::error::Error;
use crate::hex::from_hex;
use crate::random::Random;
use crate::wire::Phone;

pub struct Wallet {
    pub owner: String,
    pub keys: Keys,
    pub coins: Vec<Coin>,
}

/// What the wallet remembers about an envelope while the bank has it.
struct Waiting {
    value: u64,
    serial: Vec<u8>,
    undo: Big,
}

impl Wallet {
    pub fn new(owner: &str, keys: &Keys) -> Wallet {
        Wallet {
            owner: owner.to_string(),
            keys: keys.clone(),
            coins: Vec::new(),
        }
    }

    /// The money in the wallet.
    pub fn total(&self) -> u64 {
        self.coins.iter().map(|coin| coin.value).sum()
    }

    /// Buy coins from the bank, paid from the owner's account.
    pub fn withdraw(
        &mut self,
        bank: &Phone,
        amount: u64,
        random: &mut Random,
    ) -> Result<(), Error> {
        let (envelopes, waiting) = self.fill(amount, random)?;
        let answer =
            bank.ask(&format!("withdraw {}{envelopes}", self.owner))?;
        let coins = self.unpack(waiting, &answer)?;
        self.coins.extend(coins);
        Ok(())
    }

    /// Pay what the stall asks for, and take the change.
    pub fn pay(
        &mut self,
        stall: &Phone,
        random: &mut Random,
    ) -> Result<u64, Error> {
        let price = number(&stall.ask("price")?)?;
        let (paying, keeping) = self.choose(price)?;
        let paid: u64 = paying.iter().map(|coin| coin.value).sum();
        let (envelopes, waiting) = self.fill(paid - price, random)?;
        let coins: Vec<String> = paying.iter().map(Coin::to_text).collect();
        let line = format!("pay {} /{envelopes}", coins.join(" "));
        let answer = stall.ask(&line)?;
        self.coins = keeping;
        let change = self.unpack(waiting, &answer)?;
        self.coins.extend(change);
        Ok(price)
    }

    /// Two heaps: the coins to pay with, and the coins to keep.
    fn choose(&self, price: u64) -> Result<(Vec<Coin>, Vec<Coin>), Error> {
        let mut coins = self.coins.clone();
        coins.sort_by_key(|coin| coin.value);
        let (mut paying, mut keeping) = (Vec::new(), Vec::new());
        let mut left = price;
        // Largest first: every coin that still fits.
        for coin in coins.into_iter().rev() {
            if coin.value <= left {
                left -= coin.value;
                paying.push(coin);
            } else {
                keeping.push(coin);
            }
        }
        // Not exact? Add the smallest coin we kept. There will be change.
        if left > 0 {
            paying.push(keeping.pop().ok_or(Error::NotEnough)?);
        }
        Ok((paying, keeping))
    }

    /// New coins for an amount, each in its own closed envelope.
    fn fill(
        &self,
        amount: u64,
        random: &mut Random,
    ) -> Result<(String, Vec<Waiting>), Error> {
        let (mut envelopes, mut waiting) = (String::new(), Vec::new());
        for value in split(amount) {
            // 32 random bytes with nothing behind them: the serial number.
            let serial = blind::prepare(VARIANT, b"", random)?;
            let key = self.keys.of(value)?;
            let Blinded { message, undo } =
                blind::blind(key, VARIANT, &serial, random)?;
            let blinded = message;
            envelopes += " ";
            envelopes += &Envelope { value, blinded }.to_text();
            waiting.push(Waiting {
                value,
                serial,
                undo,
            });
        }
        Ok((envelopes, waiting))
    }

    /// Open the envelopes that came back signed.
    fn unpack(
        &self,
        waiting: Vec<Waiting>,
        answer: &str,
    ) -> Result<Vec<Coin>, Error> {
        let signed: Vec<&str> = answer.split_whitespace().collect();
        if signed.len() != waiting.len() {
            return Err(Error::NotUnderstood);
        }
        let mut coins = Vec::new();
        for (w, text) in waiting.into_iter().zip(signed) {
            let key = self.keys.of(w.value)?;
            let signature = blind::finalize(
                key,
                VARIANT,
                &w.serial,
                &from_hex(text)?,
                &w.undo,
            )?;
            coins.push(Coin {
                value: w.value,
                serial: w.serial,
                signature,
            });
        }
        Ok(coins)
    }
}
