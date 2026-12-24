//! Chapter 4: the bank, the wallet, the stall, and people who cheat.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::thread;

use carbon::bank::{self, Bank};
use carbon::big::Big;
use carbon::cli;
use carbon::coin::{Coin, Envelope, VALUES, split};
use carbon::error::Error;
use carbon::fair::fits;
use carbon::random::Random;
use carbon::rsa::SecretKey;
use carbon::stall;
use carbon::wallet::Wallet;
use carbon::wire::{Phone, Tape, lock, serve};

fn big(n: u64) -> Big {
    Big::from_u64(n)
}

/// A bank with short keys, so that the tests are quick.
fn small_bank(random: &mut Random) -> Bank {
    let mut bank = Bank::new(1024, random).unwrap();
    for (name, money) in [("baker", 100), ("lemonade", 0), ("books", 0)] {
        bank.accounts.insert(name.to_string(), money);
    }
    bank
}

fn phone(from: &str, address: SocketAddr) -> Phone {
    Phone {
        from: from.to_string(),
        to: "the other side".to_string(),
        address,
        tape: Tape::default(),
    }
}

/// An open bank, and a wallet with coins for this amount.
fn start(
    seed: u64,
    amount: u64,
) -> (Arc<Mutex<Bank>>, SocketAddr, Wallet, Random) {
    let mut random = Random::seeded(seed);
    let bank = small_bank(&mut random);
    let mut wallet = Wallet::new("baker", &bank.keys);
    let (bank, address) = bank::open(bank).unwrap();
    wallet
        .withdraw(&phone("baker", address), amount, &mut random)
        .unwrap();
    (bank, address, wallet, random)
}

fn values(coins: &[Coin]) -> Vec<u64> {
    let mut values: Vec<u64> = coins.iter().map(|c| c.value).collect();
    values.sort();
    values
}

#[test]
fn amounts_split_into_values() {
    assert_eq!(split(13), [8, 4, 1]);
    assert_eq!(split(0), [0; 0]);
    assert_eq!(split(40), [16, 16, 8]);
    for amount in 0..200 {
        assert_eq!(split(amount).iter().sum::<u64>(), amount);
    }
}

#[test]
fn coins_and_envelopes_as_text() {
    let coin = Coin {
        value: 8,
        serial: vec![1, 2],
        signature: vec![255],
    };
    assert_eq!(coin.to_text(), "8:0102:ff");
    assert_eq!(Coin::from_text("8:0102:ff"), Ok(coin));
    for bad in [
        "",
        "8",
        "8:01",
        "8:01:02:03",
        "x:01:02",
        "8:0g:02",
        "-1:0:0",
    ] {
        assert!(Coin::from_text(bad).is_err(), "{bad}");
    }
    assert!(Envelope::from_text("8").is_err());
    assert!(Envelope::from_text("8:012").is_err());
}

#[test]
fn exact_payment_and_change() {
    let (bank, address, mut wallet, mut random) = start(1, 13);
    assert_eq!(values(&wallet.coins), [1, 4, 8]);
    assert_eq!(lock(&bank).balance("baker"), Ok(87));
    let lemonade = stall::open(5, phone("lemonade", address)).unwrap();
    let lemonade = phone("baker", lemonade);

    // 4 + 1 is exact
    assert_eq!(wallet.pay(&lemonade, &mut random), Ok(5));
    assert_eq!(values(&wallet.coins), [8]);
    // 8 gives 2 + 1 back
    assert_eq!(wallet.pay(&lemonade, &mut random), Ok(5));
    assert_eq!(values(&wallet.coins), [1, 2]);
    // 3 is too little, and nothing is lost by trying
    assert_eq!(wallet.pay(&lemonade, &mut random), Err(Error::NotEnough));
    assert_eq!(wallet.total(), 3);
    assert_eq!(lock(&bank).balance("lemonade"), Ok(10));
    for coin in &wallet.coins {
        assert_eq!(coin.check(&wallet.keys), Ok(()));
    }
}

#[test]
fn no_money_appears_or_disappears() {
    let (bank, address, mut wallet, mut random) = start(2, 31);
    let stalls: Vec<Phone> = [3, 5, 7]
        .map(|price| stall::open(price, phone("books", address)).unwrap())
        .map(|address| phone("baker", address))
        .to_vec();
    let mut paid = 0;
    for step in 0..40 {
        let sold = wallet.pay(&stalls[step % 3], &mut random);
        match sold {
            Ok(price) => paid += price,
            Err(Error::NotEnough) => {
                let bank = phone("baker", address);
                match wallet.withdraw(&bank, 11, &mut random) {
                    Ok(()) => (),
                    Err(problem) => {
                        assert_eq!(
                            problem.to_string(),
                            "there is not enough money"
                        );
                    }
                }
            }
            Err(problem) => panic!("{problem}"),
        }
        let accounts: u64 = lock(&bank).accounts.values().sum();
        assert_eq!(accounts + wallet.total(), 100);
        assert_eq!(lock(&bank).balance("books"), Ok(paid));
    }
    assert!(paid > 80);
}

#[test]
fn forged_raised_and_changed_coins() {
    let (bank, _, wallet, mut random) = start(3, 1);
    let mut bank = lock(&bank);
    let coin = &wallet.coins[0];
    let mut refuse = |coin: Coin, price, why| {
        let answer = bank.deposit("lemonade", price, vec![coin], vec![]);
        assert_eq!(answer, Err(why));
    };
    let mut forged = coin.clone();
    forged.signature = random.bytes(128).unwrap();
    refuse(forged, 1, Error::BadSignature);
    for value in [2, 4, 8, 16] {
        let raised = Coin {
            value,
            ..coin.clone()
        };
        refuse(raised, value, Error::BadSignature);
    }
    let other = Coin {
        value: 3,
        ..coin.clone()
    };
    refuse(other, 3, Error::NoSuchValue(3));
    for at in 0..32 {
        let mut changed = coin.clone();
        changed.serial[at] ^= 1;
        refuse(changed, 1, Error::BadSignature);
    }
    let mut short = coin.clone();
    short.serial.pop();
    refuse(short, 1, Error::WrongLength);

    // After all that the coin itself is still good.
    let answer = bank.deposit("lemonade", 1, vec![coin.clone()], vec![]);
    assert_eq!(answer, Ok(vec![]));
}

#[test]
fn a_coin_is_paid_once() {
    let (bank, _, wallet, _) = start(4, 3);
    let mut bank = lock(&bank);
    let (two, one) = (wallet.coins[0].clone(), wallet.coins[1].clone());
    let twice = vec![one.clone(), one.clone()];
    let spent = Err(Error::AlreadySpent);
    assert_eq!(bank.deposit("lemonade", 2, twice, vec![]), spent);
    let coins = vec![one.clone()];
    assert_eq!(
        bank.deposit("lemonade", 1, coins.clone(), vec![]),
        Ok(vec![])
    );
    assert_eq!(bank.deposit("lemonade", 1, coins.clone(), vec![]), spent);
    assert_eq!(bank.deposit("books", 1, coins, vec![]), spent);
    // A spent coin beside a good one: the good one stays good.
    assert_eq!(
        bank.deposit("books", 3, vec![two.clone(), one], vec![]),
        spent
    );
    assert_eq!(bank.deposit("books", 2, vec![two], vec![]), Ok(vec![]));
    assert_eq!(bank.balance("lemonade"), Ok(1));
    assert_eq!(bank.balance("books"), Ok(2));
}

#[test]
fn two_stalls_at_the_same_moment() {
    let (bank, address, wallet, _) = start(5, 16);
    let coin = wallet.coins[0].to_text();
    let askers: Vec<_> = (0..12)
        .map(|i| {
            let stall = ["lemonade", "books"][i % 2];
            let line = format!("deposit {stall} 16 {coin}");
            thread::spawn(move || phone(stall, address).ask(&line).is_ok())
        })
        .collect();
    let paid: Vec<bool> =
        askers.into_iter().map(|a| a.join().unwrap()).collect();
    assert_eq!(paid.iter().filter(|p| **p).count(), 1);
    let bank = lock(&bank);
    let sum =
        bank.balance("lemonade").unwrap() + bank.balance("books").unwrap();
    assert_eq!(sum, 16);
}

#[test]
fn the_same_request_twice_is_charged_once() {
    let mut random = Random::seeded(6);
    let mut bank = small_bank(&mut random);
    let blinded = big(5).to_bytes(128).unwrap();
    let envelopes = vec![Envelope { value: 8, blinded }];
    let first = bank.withdraw("baker", envelopes.clone()).unwrap();
    let second = bank.withdraw("baker", envelopes.clone()).unwrap();
    assert_eq!(first, second);
    assert_eq!(bank.balance("baker"), Ok(92));
    // Somebody else with the same envelope pays for it.
    let answer = bank.withdraw("books", envelopes);
    assert_eq!(answer, Err(Error::NotEnough));
}

#[test]
fn amounts_must_add_up() {
    let (bank, _, wallet, _) = start(7, 8);
    let mut bank = lock(&bank);
    let coins = wallet.coins.clone();
    let blinded = big(5).to_bytes(128).unwrap();
    let change = |value| {
        let blinded = blinded.clone();
        vec![Envelope { value, blinded }]
    };
    let wrong = Err(Error::WrongAmount);
    assert_eq!(bank.deposit("books", 5, coins.clone(), change(4)), wrong);
    assert_eq!(bank.deposit("books", 5, coins.clone(), change(2)), wrong);
    assert_eq!(bank.deposit("books", 9, coins.clone(), vec![]), wrong);
    let huge = u64::MAX - 7;
    assert_eq!(
        bank.deposit("books", huge, coins.clone(), change(16)),
        wrong
    );
    assert_eq!(
        bank.deposit("nobody", 8, coins.clone(), vec![]),
        Err(Error::NoAccount("nobody".to_string()))
    );
    // An envelope that is too long is refused before the coin is spent.
    let long = vec![Envelope {
        value: 1,
        blinded: vec![0; 129],
    }];
    assert_eq!(
        bank.deposit("books", 7, coins.clone(), long),
        Err(Error::WrongLength)
    );
    assert_eq!(bank.balance("books"), Ok(0));
    assert_eq!(bank.deposit("books", 8, coins, vec![]), Ok(vec![]));
}

#[test]
fn nonsense_on_the_wire() {
    let (_, address, wallet, _) = start(8, 1);
    let bank = phone("baker", address);
    for line in [
        "",
        "hello",
        "withdraw",
        "withdraw baker 8",
        "withdraw baker 3:00",
        "withdraw baker 1:zz",
        "withdraw nobody 1:00",
        "withdraw baker 18446744073709551615:00 2:00",
        "deposit books",
        "deposit books 1 / 18446744073709551615:00 2:00",
        "deposit books -1 /",
        "deposit books 1 1:00:00 /",
    ] {
        let answer = bank.ask(line);
        assert!(matches!(answer, Err(Error::Refused(_))), "{line}");
    }
    // A line without an end: the bank hangs up and goes on.
    let endless = "x".repeat(200_000);
    assert!(matches!(bank.ask(&endless), Err(Error::Network(_))));
    let coin = wallet.coins[0].to_text();
    let good = bank.ask(&format!("deposit books 1 {coin}"));
    assert_eq!(good, Ok(String::new()));
}

#[test]
fn a_wallet_looks_at_what_the_bank_returns() {
    let mut random = Random::seeded(9);
    let bank = small_bank(&mut random);
    let mut wallet = Wallet::new("baker", &bank.keys);
    let wrong = "00".repeat(128);
    let liar = serve(move |_| Ok(wrong.clone())).unwrap();
    let answer = wallet.withdraw(&phone("baker", liar), 8, &mut random);
    assert_eq!(answer, Err(Error::BadSignature));
    let silent = serve(|_| Ok(String::new())).unwrap();
    let answer = wallet.withdraw(&phone("baker", silent), 8, &mut random);
    assert_eq!(answer, Err(Error::NotUnderstood));
    assert_eq!(wallet.total(), 0);
}

#[test]
fn every_envelope_fits_every_coin_by_pencil() {
    // The clock of 33: envelopes 7 and 31 were signed as 28 and 4, and
    // the slips 5 and 10 came back with the signatures 14 and 10.
    let key = SecretKey::from_primes(&big(3), &big(11), 3).unwrap();
    for (envelope, signed) in [(7, 28), (31, 4)] {
        assert_eq!(key.raw_sign(&big(envelope)), Ok(big(signed)));
        for (slip, signature) in [(5, 14), (10, 10)] {
            assert_eq!(key.raw_sign(&big(slip)), Ok(big(signature)));
            let envelope = Envelope {
                value: 1,
                blinded: vec![envelope as u8],
            };
            let coin = Coin {
                value: 1,
                serial: vec![slip as u8],
                signature: vec![signature as u8],
            };
            let signed = [signed as u8];
            assert_eq!(fits(&key.public, &envelope, &signed, &coin), Ok(true));
        }
    }
    let secrets = [(28, 14, 2), (4, 14, 5), (28, 10, 16), (4, 10, 7)];
    for (signed, signature, secret) in secrets {
        assert_eq!(secret * signature % 33, signed);
    }
}

#[test]
fn a_bank_has_a_key_for_each_value() {
    let mut random = Random::seeded(10);
    let bank = small_bank(&mut random);
    for a in VALUES {
        for b in VALUES {
            let same = bank.keys.of(a).unwrap() == bank.keys.of(b).unwrap();
            assert_eq!(same, a == b);
        }
    }
    assert_eq!(bank.keys.of(3), Err(Error::NoSuchValue(3)));
}

#[test]
fn the_commands() {
    let run = |word: &str| {
        cli::run(&[word, "--seed", "4"].map(String::from)).unwrap()
    };
    let buy = run("buy");
    assert!(buy.contains("in the wallet: coins of 2 and 1"));
    let fair = run("fair");
    assert!(fair.contains("numbers that stand in both lists: 0"));
    assert!(fair.contains("    8     3          2      6               6"));
    let cheat = run("cheat");
    assert_eq!(cheat.matches("the signature is not good").count(), 3);
    assert_eq!(cheat.matches("already spent").count(), 2);
    assert_eq!(cheat.matches(" paid").count(), 1);
    assert!(cheat.ends_with("the same answer: true\n  charged: 1"));
}
