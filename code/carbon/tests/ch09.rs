//! Chapter 9: the made-up fair, and somebody who tries to name everybody.

use carbon::cli;
use carbon::coin::{Keys, VALUES};
use carbon::crowd::{
    AS_THEY_LIKE, BOTH, CURES, Day, Fetch, Habits, Look, Payment, Sale,
    VISITORS, crowd, fingerprint, watch,
};
use carbon::random::Random;
use carbon::rsa::SecretKey;

const MORE: Habits = Habits {
    fetch: Fetch::More,
    ..AS_THEY_LIKE
};

fn sale(time: u64, coins: &[u64]) -> Sale {
    Sale {
        time,
        amount: coins.iter().sum(),
        coins: coins.to_vec(),
    }
}

fn paid(time: u64, price: u64, coins: &[u64]) -> Payment {
    Payment {
        time,
        price,
        coins: coins.to_vec(),
    }
}

fn run(words: &str) -> String {
    let words: Vec<String> = words.split(' ').map(String::from).collect();
    cli::run(&words).unwrap()
}

/// A day on which everybody but the first few did the same dull thing.
fn quiet_day(sales: &[Sale], payments: &[Payment]) -> Day {
    let mut day = Day {
        sales: vec![sale(900, &[2]); VISITORS],
        payments: vec![paid(910, 2, &[2]); VISITORS],
    };
    day.sales[..sales.len()].clone_from_slice(sales);
    day.payments[..payments.len()].clone_from_slice(payments);
    day
}

#[test]
fn a_payment_fits_by_amount_and_by_time() {
    let fits = |s: &Sale, p: &Payment| BOTH.fits(&AS_THEY_LIKE, s, p);
    let baker = sale(600, &[8, 4, 1]);
    assert!(fits(&baker, &paid(601, 13, &[8, 4, 1])));
    assert!(fits(&baker, &paid(630, 13, &[8, 4, 1])));
    // too late, not later at all, another amount
    assert!(!fits(&baker, &paid(631, 13, &[8, 4, 1])));
    assert!(!fits(&baker, &paid(600, 13, &[8, 4, 1])));
    assert!(!fits(&baker, &paid(610, 5, &[4, 1])));
}

#[test]
fn coins_have_to_come_out_of_the_sale() {
    let look = Look {
        amounts: true,
        times: false,
    };
    let fits = |s: &[u64], price, p: &[u64]| {
        look.fits(&MORE, &sale(600, s), &paid(610, price, p))
    };
    assert!(fits(&[8, 4, 1], 5, &[4, 1]));
    assert!(fits(&[16, 8], 9, &[16, 8]));
    // no 2 in there, only one 4, less than the price, far too much
    assert!(!fits(&[8, 4, 1], 6, &[4, 2]));
    assert!(!fits(&[8, 4], 8, &[4, 4]));
    assert!(!fits(&[4], 5, &[4, 1]));
    assert!(!fits(&[16, 4], 4, &[4]));
}

#[test]
fn one_fair_by_hand() {
    // Three visitors. The third fetched 32 to be safe and paid 13.
    let sales = [
        sale(600, &[8, 4, 1]),
        sale(605, &[8, 4]),
        sale(606, &[16, 16]),
    ];
    let payments = [
        paid(700, 13, &[8, 4, 1]), // sat in the sun first
        paid(610, 12, &[8, 4]),
        paid(620, 13, &[16]),
    ];
    let day = quiet_day(&sales, &payments);
    let names = |look, who: usize| {
        crowd(
            look,
            &AS_THEY_LIKE,
            std::slice::from_ref(&day),
            &[&day.payments[who]],
        )
    };
    assert_eq!(names(BOTH, 0).len(), VISITORS); // nobody fits: no idea
    assert_eq!(names(BOTH, 1), [1]); // named rightly
    assert_eq!(names(BOTH, 2), [0]); // named wrongly
    let times = Look {
        amounts: false,
        times: true,
    };
    assert_eq!(names(times, 1), [0, 1, 2]);
    let tally = watch(BOTH, &AS_THEY_LIKE, &[day]);
    assert_eq!((tally.rightly, tally.wrongly), (1, 1));
    assert_eq!(tally.unnamed(), 998);
}

#[test]
fn two_days_leave_the_names_that_fit_both() {
    let one = quiet_day(
        &[sale(600, &[4, 1]), sale(601, &[4, 1])],
        &[paid(610, 5, &[4, 1])],
    );
    let two = quiet_day(
        &[sale(600, &[8]), sale(601, &[4]), sale(602, &[8])],
        &[paid(610, 8, &[8])],
    );
    let days = [one, two];
    let payments = [&days[0].payments[0], &days[1].payments[0]];
    let alone =
        |d: usize| crowd(BOTH, &AS_THEY_LIKE, &days[d..=d], &payments[d..=d]);
    assert_eq!(alone(0), [0, 1]);
    assert_eq!(alone(1), [0, 2]);
    assert_eq!(crowd(BOTH, &AS_THEY_LIKE, &days, &payments), [0]);
}

#[test]
fn everybody_keeps_to_the_habits() {
    for (name, habits) in CURES {
        let day = habits.day(&mut Random::seeded(1)).unwrap();
        assert_eq!(day.sales.len(), VISITORS, "{name}");
        assert_eq!(day.payments.len(), VISITORS, "{name}");
        for (sale, paid) in day.sales.iter().zip(&day.payments) {
            assert_eq!(sale.coins.iter().sum::<u64>(), sale.amount);
            assert!(paid.price >= 2 && paid.price <= sale.amount);
            assert!(paid.coins.iter().sum::<u64>() >= paid.price);
            assert!(sale.time < paid.time);
            assert!(paid.time < 20 * 60);
            assert_eq!(habits.early, sale.time < 600);
        }
    }
}

#[test]
fn the_buyer_is_on_the_list_when_everybody_does_the_usual() {
    // Without the visitors who sit down first, "some more" always fits.
    let day = MORE.day(&mut Random::seeded(2)).unwrap();
    for (sale, paid) in day.sales.iter().zip(&day.payments) {
        if paid.time <= sale.time + 30 {
            assert!(BOTH.fits(&MORE, sale, paid));
        }
    }
}

#[test]
fn the_same_for_everybody_gives_nothing_away() {
    let (_, habits) = CURES[6];
    let mut random = Random::seeded(3);
    let days: Vec<Day> =
        (0..3).map(|_| habits.day(&mut random).unwrap()).collect();
    let tally = watch(BOTH, &habits, &days);
    assert!(tally.crowds.iter().all(|size| *size == VISITORS));
    assert_eq!(tally.unnamed(), VISITORS);
}

#[test]
fn the_same_seed_gives_the_same_fair() {
    let text = run("crowd --seed 9");
    assert_eq!(text, run("crowd --seed 9"));
    assert_ne!(text, run("crowd --seed 10"));
    assert!(text.contains(
        "both                  84              29         887              4"
    ));
}

#[test]
fn another_key_gives_another_fingerprint() {
    let mut random = Random::seeded(5);
    let mut keys = Keys(
        VALUES
            .map(|v| (v, SecretKey::generate(512, &mut random).unwrap().public))
            .to_vec(),
    );
    let before = fingerprint(&keys);
    assert_eq!(before, fingerprint(&keys.clone()));
    for at in 0..VALUES.len() {
        let other = SecretKey::generate(512, &mut random).unwrap().public;
        let old = std::mem::replace(&mut keys.0[at].1, other);
        assert_ne!(before, fingerprint(&keys));
        keys.0[at].1 = old;
    }
    assert_eq!(before, fingerprint(&keys));
    keys.0.swap(0, 1);
    assert_ne!(before, fingerprint(&keys));
}

#[test]
fn a_coin_from_a_special_key_fails_the_posters_keys() {
    let text = run("poster --seed 9");
    assert!(text.contains("special key: good"));
    assert!(text.contains("poster's key: the signature is not good"));
}
