//! Chapter 1: the envelope, on a clock of 33 hours.

use carbon::pencil::story;
use carbon::small::{inverse, pow};

/// The visitor's and the bank's sums, without the words.
fn envelope(slip: u64, secret: u64) -> (u64, u64, u64) {
    let sent = slip * pow(secret, 3, 33) % 33;
    let back = pow(sent, 7, 33);
    (sent, back, back * inverse(secret, 33).unwrap() % 33)
}

#[test]
fn the_examples_of_the_chapter() {
    assert_eq!(envelope(5, 2), (7, 28, 14));
    assert_eq!(envelope(19, 2), (20, 26, 13));
    assert_eq!(envelope(2, 5), (19, 13, 29));
    assert_eq!(pow(14, 3, 33), 5);
    assert_eq!(pow(13, 3, 33), 19);
    assert_eq!(pow(29, 3, 33), 2);
}

#[test]
fn the_envelope_changes_nothing_for_any_slip_or_secret() {
    for slip in 0..33 {
        for secret in 1..33 {
            if inverse(secret, 33).is_some() {
                assert_eq!(envelope(slip, secret).2, pow(slip, 7, 33));
            }
        }
        assert_eq!(pow(pow(slip, 7, 33), 3, 33), slip);
    }
}

#[test]
fn twenty_numbers_have_an_undo_number() {
    let with: Vec<u64> =
        (1..33).filter(|&a| inverse(a, 33).is_some()).collect();
    assert_eq!(with.len(), 20);
    assert!(with.iter().all(|a| a % 3 != 0 && a % 11 != 0));
    assert_eq!(inverse(2, 33), Some(17));
    assert_eq!(inverse(3, 33), None);
}

#[test]
fn a_seven_could_hide_any_of_the_twenty() {
    // For each of these slips exactly one secret gives a 7.
    for slip in (1..33).filter(|&a| inverse(a, 33).is_some()) {
        let secrets = (1..33)
            .filter(|&r| inverse(r, 33).is_some())
            .filter(|&r| envelope(slip, r).0 == 7);
        assert_eq!(secrets.count(), 1, "slip {slip}");
    }
    assert_eq!(envelope(4, 10).0, 7);
}

#[test]
fn wrong_input_gets_a_sentence() {
    assert!(story(5, 3).unwrap_err().contains("no undo number"));
    assert!(story(40, 2).is_err());
    assert!(story(5, 0).is_err());
    assert!(story(5, 2).unwrap().ends_with("signed by the bank"));
}
