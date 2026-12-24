//! A made-up fair of 1,000 visitors, and somebody who holds both of the
//! bank's lists and tries to put a name to every payment.
//!
//! There are no signatures in here. Chapter 4 showed that the numbers on
//! envelopes and coins fit every pair, so only times and amounts are left.

use crate::big::Big;
use crate::blind::{self, Blinded};
use crate::coin::{Coin, Keys, VALUES, VARIANT, split};
use crate::error::Error;
use crate::hex::{short, to_hex};
use crate::random::Random;
use crate::rsa::SecretKey;
use crate::sha512::sha384;

pub const VISITORS: usize = 1000;
/// Biscuit, tea, lemonade, book.
const PRICES: [u64; 4] = [2, 3, 5, 8];
/// The dearest basket is four books.
const ROUND: u64 = 32;
/// Most visitors pay within so many minutes of fetching their coins.
const SOON: u64 = 30;
/// How much more some of them fetch than they need.
const EXTRA: u64 = 15;
const FAIRS: u64 = 100;

/// How much a visitor fetches from the bank.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fetch {
    /// What the basket costs. One in ten fetches 32, to be safe.
    Price,
    /// From 1 to `EXTRA` more than the basket costs.
    More,
    /// Everybody fetches 32.
    Round,
}

/// What the visitors of one fair do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Habits {
    pub fetch: Fetch,
    /// Fetch between eight and ten, before the gate opens.
    pub early: bool,
    /// The bank sells coins of 1 only.
    pub ones: bool,
}

/// What people do when nobody has told them to be careful.
pub const AS_THEY_LIKE: Habits = Habits {
    fetch: Fetch::Price,
    early: false,
    ones: false,
};

/// A line in the bank's first list: a visitor has fetched coins.
#[derive(Clone, Debug)]
pub struct Sale {
    pub time: u64,
    pub amount: u64,
    pub coins: Vec<u64>,
}

/// A line in the second list: a stall has handed in coins.
#[derive(Clone, Debug)]
pub struct Payment {
    pub time: u64,
    pub price: u64,
    pub coins: Vec<u64>,
}

/// One day. Sale 7 and payment 7 both belong to visitor 7. The watcher
/// is not told that. We use it afterwards, to see who was right.
pub struct Day {
    pub sales: Vec<Sale>,
    pub payments: Vec<Payment>,
}

/// A number from `low` to `high`, each as likely as the others.
fn pick(random: &mut Random, low: u64, high: u64) -> Result<u64, Error> {
    let drawn = random.below(&Big::from_u64(high - low + 1))?;
    let bytes = drawn.to_bytes(8)?;
    Ok(low + bytes.iter().fold(0, |n, b| n * 256 + u64::from(*b)))
}

impl Habits {
    /// One day at the fair. All times are minutes after midnight.
    pub fn day(&self, random: &mut Random) -> Result<Day, Error> {
        let (mut sales, mut payments) = (Vec::new(), Vec::new());
        for _ in 0..VISITORS {
            let mut price = 0;
            for _ in 0..pick(random, 1, 4)? {
                price += PRICES[pick(random, 0, 3)? as usize];
            }
            let careful = pick(random, 1, 10)? == 1;
            let amount = match self.fetch {
                Fetch::Price if careful => ROUND,
                Fetch::Price => price,
                Fetch::More => price + pick(random, 1, EXTRA)?,
                Fetch::Round => ROUND,
            };
            let arrives = pick(random, 10 * 60, 17 * 60 - 1)?;
            // One in ten sits down in the sun first.
            let sits = pick(random, 1, 10)? == 1;
            let longest = if sits { 180 } else { SOON };
            let pays = arrives + pick(random, 1, longest)?;
            let fetches = if self.early {
                pick(random, 8 * 60, 10 * 60 - 1)?
            } else {
                arrives
            };
            let coins = if self.ones {
                vec![1; amount as usize]
            } else {
                split(amount)
            };
            payments.push(Payment {
                time: pays,
                price,
                coins: hand_over(&coins, price),
            });
            sales.push(Sale {
                time: fetches,
                amount,
                coins,
            });
        }
        Ok(Day { sales, payments })
    }
}

/// The wallet's rule of chapter 4: largest first, every coin that still
/// fits, and one more if that is not enough.
fn hand_over(coins: &[u64], price: u64) -> Vec<u64> {
    let (mut paying, mut keeping, mut left) = (Vec::new(), Vec::new(), price);
    for &coin in coins {
        if coin <= left {
            left -= coin;
            paying.push(coin);
        } else {
            keeping.push(coin);
        }
    }
    if left > 0 {
        paying.extend(keeping.pop());
        paying.sort_by(|a, b| b.cmp(a));
    }
    paying
}

/// What the watcher looks at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Look {
    pub amounts: bool,
    pub times: bool,
}

pub const BOTH: Look = Look {
    amounts: true,
    times: true,
};

impl Look {
    /// Would the watcher believe that this visitor made this payment?
    /// The watcher knows what people at this fair usually do.
    pub fn fits(&self, habits: &Habits, sale: &Sale, paid: &Payment) -> bool {
        let soon = habits.early || paid.time <= sale.time + SOON;
        if self.times && !(sale.time < paid.time && soon) {
            return false;
        }
        let most = paid.price + EXTRA;
        !self.amounts
            || match habits.fetch {
                Fetch::Price => sale.amount == paid.price,
                Fetch::More => {
                    sale.amount > paid.price
                        && sale.amount <= most
                        && holds(&sale.coins, &paid.coins)
                }
                Fetch::Round => true,
            }
    }
}

/// Are all the coins of a payment among the coins of a sale? Both rows
/// go from large to small, so one walk along the sale is enough.
fn holds(sale: &[u64], paid: &[u64]) -> bool {
    let mut sale = sale.iter();
    paid.iter().all(|coin| sale.any(|other| other == coin))
}

/// Everybody who could have made these payments. There is one payment
/// from each day, and the same person made them all.
pub fn crowd(
    look: Look,
    habits: &Habits,
    days: &[Day],
    payments: &[&Payment],
) -> Vec<usize> {
    let mut fitting = vec![0; VISITORS];
    for (day, paid) in days.iter().zip(payments) {
        for (count, sale) in fitting.iter_mut().zip(&day.sales) {
            *count += u32::from(look.fits(habits, sale, paid));
        }
    }
    // The names that fit on the most days. If nobody fits on any day,
    // the watcher knows nothing, and that is everybody.
    let most = fitting.iter().max().copied().unwrap_or(0);
    (0..VISITORS)
        .filter(|name| fitting[*name] == most)
        .collect()
}

/// How the watcher did, over all the payments of a fair.
#[derive(Clone, Debug, Default)]
pub struct Tally {
    pub rightly: usize,
    pub wrongly: usize,
    /// The size of every payment's crowd, small ones first.
    pub crowds: Vec<usize>,
}

impl Tally {
    pub fn unnamed(&self) -> usize {
        VISITORS - self.rightly - self.wrongly
    }
}

/// Try to name everybody.
pub fn watch(look: Look, habits: &Habits, days: &[Day]) -> Tally {
    let mut tally = Tally::default();
    for who in 0..VISITORS {
        let payments: Vec<&Payment> =
            days.iter().map(|day| &day.payments[who]).collect();
        let crowd = crowd(look, habits, days, &payments);
        if crowd.len() == 1 && crowd[0] == who {
            tally.rightly += 1;
        } else if crowd.len() == 1 {
            tally.wrongly += 1;
        }
        tally.crowds.push(crowd.len());
    }
    tally.crowds.sort();
    tally
}

fn days(
    habits: &Habits,
    count: usize,
    random: &mut Random,
) -> Result<Vec<Day>, Error> {
    (0..count).map(|_| habits.day(random)).collect()
}

fn middle(numbers: &[usize]) -> usize {
    numbers[numbers.len() / 2]
}

const LOOKS: [(&str, Look); 3] = [
    (
        "amounts",
        Look {
            amounts: true,
            times: false,
        },
    ),
    (
        "times",
        Look {
            amounts: false,
            times: true,
        },
    ),
    ("both", BOTH),
];

/// One fair: six payments looked at closely, then all of them.
pub fn one_fair(random: &mut Random) -> Result<String, Error> {
    let mut lines = vec![random.describe()];
    let habits = AS_THEY_LIKE;
    let fair = days(&habits, 1, random)?;
    let mut order: Vec<usize> = (0..VISITORS).collect();
    order.sort_by_key(|who| fair[0].payments[*who].time);
    let noon = order
        .into_iter()
        .filter(|who| fair[0].payments[*who].time >= 12 * 60);
    lines.push("payment        visitors who fit by".to_string());
    lines.push(
        "time   price   amount   time   both   the watcher says    it was"
            .to_string(),
    );
    for who in noon.take(6) {
        let paid = &fair[0].payments[who];
        let [amount, time, both] =
            LOOKS.map(|(_, look)| crowd(look, &habits, &fair, &[paid]));
        let fit = |crowd: &[usize]| match crowd.len() {
            VISITORS => 0,
            some => some,
        };
        let says = match both[..] {
            [name] => format!("visitor {name}"),
            _ => "nothing".to_string(),
        };
        lines.push(format!(
            "{:02}:{:02}  {:>5}   {:>6}   {:>4}   {:>4}   {says:<17}   {who}",
            paid.time / 60,
            paid.time % 60,
            paid.price,
            fit(&amount),
            fit(&time),
            fit(&both),
        ));
    }
    lines.push("ALL 1,000 PAYMENTS".to_string());
    lines.push(
        "looks at   named rightly   named wrongly   not named   middle crowd"
            .to_string(),
    );
    for (name, look) in LOOKS {
        let tally = watch(look, &habits, &fair);
        lines.push(format!(
            "{name:<8}   {:>13}   {:>13}   {:>9}   {:>12}",
            tally.rightly,
            tally.wrongly,
            tally.unnamed(),
            middle(&tally.crowds)
        ));
    }
    lines.push("HOW LARGE THE CROWDS ARE".to_string());
    lines.push(
        "looks at     1   2 to 4   5 to 19   20 to 99   100 and more"
            .to_string(),
    );
    for (name, look) in LOOKS {
        let crowds = watch(look, &habits, &fair).crowds;
        let up_to = |size| crowds.partition_point(|crowd| *crowd <= size);
        let [a, b, c, d] = [1, 4, 19, 99].map(up_to);
        lines.push(format!(
            "{name:<8}  {a:>4}   {:>6}   {:>7}   {:>8}   {:>12}",
            b - a,
            c - b,
            d - c,
            crowds.len() - d
        ));
    }
    Ok(lines.join("\n"))
}

/// The same question for many fairs, each from a seed of its own.
fn many(
    seed: u64,
    look: Look,
    habits: &Habits,
    count: usize,
) -> Result<Vec<Tally>, Error> {
    (seed..seed + FAIRS)
        .map(|seed| {
            let fair = days(habits, count, &mut Random::seeded(seed))?;
            Ok(watch(look, habits, &fair))
        })
        .collect()
}

/// Lowest, middle and highest of the fairs.
fn spread(tallies: &[Tally], what: impl Fn(&Tally) -> usize) -> [usize; 3] {
    let mut numbers: Vec<usize> = tallies.iter().map(what).collect();
    numbers.sort();
    [numbers[0], middle(&numbers), numbers[numbers.len() - 1]]
}

fn heading(seed: u64, first: &str) -> Vec<String> {
    vec![
        format!(
            "random: seeds {seed} to {}, one fair each",
            seed + FAIRS - 1
        ),
        format!(
            "{:<27} named rightly    named wrongly  not named  crowd",
            ""
        ),
        format!("{first:<27} low  mid high    low  mid high        mid    mid"),
    ]
}

fn line(name: &str, tallies: &[Tally]) -> String {
    let [a, b, c] = spread(tallies, |t| t.rightly);
    let [d, e, f] = spread(tallies, |t| t.wrongly);
    let [_, unnamed, _] = spread(tallies, Tally::unnamed);
    let [_, crowd, _] = spread(tallies, |t| middle(&t.crowds));
    format!(
        "{name:<27}{a:>4} {b:>4} {c:>4}   {d:>4} {e:>4} {f:>4}  \
         {unnamed:>9}  {crowd:>5}"
    )
}

/// 100 fairs: what each list gives away, and what regulars give away.
pub fn many_fairs(seed: u64) -> Result<String, Error> {
    let mut lines = heading(seed, "the watcher looks at");
    for (name, look) in LOOKS {
        lines.push(line(name, &many(seed, look, &AS_THEY_LIKE, 1)?));
    }
    for count in 2..=4 {
        let name = format!("both, on {count} days");
        lines.push(line(&name, &many(seed, BOTH, &AS_THEY_LIKE, count)?));
    }
    Ok(lines.join("\n"))
}

pub const CURES: [(&str, Habits); 7] = [
    ("as they like", AS_THEY_LIKE),
    (
        "coins of 1 only",
        Habits {
            ones: true,
            ..AS_THEY_LIKE
        },
    ),
    (
        "some more than needed",
        Habits {
            fetch: Fetch::More,
            ..AS_THEY_LIKE
        },
    ),
    (
        "some more, coins of 1 only",
        Habits {
            fetch: Fetch::More,
            ones: true,
            ..AS_THEY_LIKE
        },
    ),
    (
        "everybody 32",
        Habits {
            fetch: Fetch::Round,
            ..AS_THEY_LIKE
        },
    ),
    (
        "before ten",
        Habits {
            early: true,
            ..AS_THEY_LIKE
        },
    ),
    (
        "everybody 32, before ten",
        Habits {
            fetch: Fetch::Round,
            early: true,
            ones: false,
        },
    ),
];

/// The cures, one at a time, for one visit and for three.
pub fn cures(seed: u64) -> Result<String, Error> {
    let mut lines = heading(seed, "ONE VISIT");
    for (name, habits) in CURES {
        lines.push(line(name, &many(seed, BOTH, &habits, 1)?));
    }
    lines.push("THREE VISITS BY THE SAME PERSON".to_string());
    for (name, habits) in CURES {
        lines.push(line(name, &many(seed, BOTH, &habits, 3)?));
    }
    lines.push("WHAT IT COSTS, for each visitor on average".to_string());
    lines.push(format!("{:<27}left over   coins signed", ""));
    for (name, habits) in CURES {
        let (mut left, mut signed) = (0, 0);
        for seed in seed..seed + FAIRS {
            let day = habits.day(&mut Random::seeded(seed))?;
            for (sale, paid) in day.sales.iter().zip(&day.payments) {
                let change = paid.coins.iter().sum::<u64>() - paid.price;
                let coins = if habits.ones { 0 } else { split(change).len() };
                left += sale.amount - paid.price;
                signed += sale.coins.len() + coins;
            }
        }
        let all = (FAIRS as usize * VISITORS) as f64;
        lines.push(format!(
            "{name:<27}{:>9.1}   {:>12.1}",
            left as f64 / all,
            signed as f64 / all
        ));
    }
    Ok(lines.join("\n"))
}

/// One short number for all the bank's public keys. Two people who read
/// the same number have been given the same keys.
pub fn fingerprint(keys: &Keys) -> String {
    let texts: Vec<String> = keys
        .0
        .iter()
        .map(|(value, key)| format!("{value}\n{}", key.to_text()))
        .collect();
    short(&to_hex(&sha384(texts.concat().as_bytes())))
}

/// A bank that gives the gardener a key of 16 that nobody else has.
pub fn poster(random: &mut Random) -> Result<String, Error> {
    let mut lines = vec![random.describe()];
    let mut poster = Vec::new();
    for value in VALUES {
        poster.push((value, SecretKey::generate(2048, random)?.public));
    }
    let poster = Keys(poster);
    let special = SecretKey::generate(2048, random)?;
    let mut gardener = poster.clone();
    for (value, key) in &mut gardener.0 {
        if *value == 16 {
            *key = special.public.clone();
        }
    }
    let baker = poster.clone();
    lines.push(format!("on the poster      {}", fingerprint(&poster)));
    lines.push(format!("baker's wallet     {}", fingerprint(&baker)));
    lines.push(format!("gardener's wallet  {}", fingerprint(&gardener)));

    let serial = blind::prepare(VARIANT, b"", random)?;
    let Blinded { message, undo } =
        blind::blind(&special.public, VARIANT, &serial, random)?;
    let signed = blind::blind_sign(&special, &message)?;
    let coin = Coin {
        value: 16,
        signature: blind::finalize(
            &special.public,
            VARIANT,
            &serial,
            &signed,
            &undo,
        )?,
        serial,
    };
    lines.push("the gardener's coin of 16".to_string());
    for (name, keys) in [("special key", &gardener), ("poster's key", &poster)]
    {
        let verdict = match coin.check(keys) {
            Ok(()) => "good".to_string(),
            Err(problem) => problem.to_string(),
        };
        lines.push(format!("  checked with the {name}: {verdict}"));
    }
    Ok(lines.join("\n"))
}
