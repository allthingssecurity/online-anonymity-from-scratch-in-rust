//! Chapter 8: one key for one statement, and attempts to cheat.

use carbon::claims::{BANDS, BallotBox, Checker, Claim, Stamp, count, vote};
use carbon::cli;
use carbon::error::Error;
use carbon::random::Random;

const USED: Error = Error::Token("this number was used before");

#[test]
fn a_token_works_once_and_for_its_own_statement() {
    let mut random = Random::seeded(1);
    let mut adult = Stamp::new(&mut random).unwrap();
    let mut ride = Stamp::new(&mut random).unwrap();
    let mut tent = Checker::new(adult.public());
    let mut wheel = Checker::new(ride.public());
    let one = Claim::fetch(&mut adult, "", &mut random).unwrap();
    let two = Claim::fetch(&mut adult, "", &mut random).unwrap();
    assert_ne!(one.number(), two.number());
    assert_eq!(adult.signed, 2);
    assert_eq!(tent.take(&one), Ok(()));
    assert_eq!(tent.take(&one), Err(USED));
    assert_eq!(tent.take(&two), Ok(()));
    // the text on the slip is worth nothing: the stamp decides
    let child = Claim::fetch(&mut ride, "over 18", &mut random).unwrap();
    assert_eq!(child.text(), "over 18");
    assert_eq!(tent.take(&child), Err(Error::BadSignature));
    assert_eq!(wheel.take(&child), Ok(()));
    // a refused token is not crossed off
    let fresh = Claim::fetch(&mut adult, "", &mut random).unwrap();
    let changed = fresh.rewritten("x");
    assert_eq!(tent.take(&changed), Err(Error::BadSignature));
    assert_eq!(tent.take(&fresh), Ok(()));
}

#[test]
fn the_stamp_sees_only_an_envelope_and_counts() {
    let mut random = Random::seeded(2);
    let mut stamp = Stamp::new(&mut random).unwrap();
    assert_eq!(stamp.press(&[1; 255]), Err(Error::WrongLength));
    assert_eq!(stamp.press(&[0xff; 256]), Err(Error::TooLarge));
    assert_eq!(stamp.signed, 0);
    assert_eq!(stamp.press(&[1; 256]).unwrap().len(), 256);
    assert_eq!(stamp.signed, 1);
}

#[test]
fn cheats_at_the_ballot_box() {
    let mut random = Random::seeded(3);
    let mut stamp = Stamp::new(&mut random).unwrap();
    let mut other = Stamp::new(&mut random).unwrap();
    let mut ballots = BallotBox::new(stamp.public());
    let mut ballot = |stamp: &mut Stamp, band: &str| {
        Claim::fetch(stamp, band, &mut random).unwrap()
    };
    let good = ballot(&mut stamp, BANDS[0]);
    assert_eq!(ballots.put(good.clone()), Ok(()));
    assert_eq!(ballots.put(good.clone()), Err(USED));
    let changed = good.rewritten(BANDS[1]);
    assert_eq!(ballots.put(changed), Err(Error::BadSignature));
    let strange = ballot(&mut stamp, "The Nobodies");
    assert_eq!(ballots.put(strange), Err(Error::Token("no such band")));
    let elsewhere = ballot(&mut other, BANDS[0]);
    assert_eq!(ballots.put(elsewhere), Err(Error::BadSignature));
    assert_eq!(ballots.to_text().lines().count(), 1);
}

#[test]
fn anybody_can_count_again() {
    let done = vote(0, &mut Random::seeded(4)).unwrap();
    let text = count(&done.ballots, &done.key).unwrap();
    assert!(text.starts_with("good ballots: 12\n"));
    assert!(text.ends_with("refused: 0"));
    let numbers: Vec<&str> =
        done.ballots.lines().map(|line| &line[..64]).collect();
    assert!(numbers.is_sorted());

    // a line copied, a line changed, a line of nonsense
    let line = done.ballots.lines().next().unwrap();
    let band = line.splitn(3, ' ').nth(2).unwrap();
    let other = BANDS.iter().find(|b| **b != band).unwrap();
    let changed = done.ballots.replacen(band, other, 1);
    let text = count(&changed, &done.key).unwrap();
    assert!(text.starts_with("good ballots: 11\n"));
    assert!(text.ends_with(": the signature is not good"));
    let copied = format!("{}{line}\n", done.ballots);
    let text = count(&copied, &done.key).unwrap();
    assert!(text.ends_with("line 13: this number was used before"));
    for nonsense in ["", "x", "ab cd The Kites", "ab"] {
        let text = format!("{}{nonsense}\n", done.ballots);
        let text = count(&text, &done.key).unwrap();
        assert!(text.starts_with("good ballots: 12\n"));
        assert!(text.contains("refused: 1"), "{nonsense:?}");
    }
    // the wrong key counts nothing
    let elsewhere = vote(0, &mut Random::seeded(5)).unwrap();
    let text = count(&done.ballots, &elsewhere.key).unwrap();
    assert!(text.starts_with("good ballots: 0\n"));
}

#[test]
fn a_cheating_desk_is_not_noticed() {
    let done = vote(3, &mut Random::seeded(6)).unwrap();
    let text = count(&done.ballots, &done.key).unwrap();
    assert!(text.starts_with("good ballots: 15\n"));
    assert!(text.ends_with("refused: 0"));
}

#[test]
fn the_shown_runs() {
    let run = |words: &[&str]| {
        let words: Vec<String> = words.iter().map(|w| w.to_string()).collect();
        cli::run(&words).unwrap()
    };
    let text = run(&["tent", "--seed", "1"]);
    assert_eq!(text.matches(" over 18\n").count(), 2);
    assert_eq!(text.matches("refused").count(), 2);
    assert!(text.ends_with(" over 18"));
    let text = run(&["rides", "--seed", "1"]);
    assert_eq!(text.matches("one ride").count(), 3);
    assert_eq!(text.matches("refused").count(), 1);
}
