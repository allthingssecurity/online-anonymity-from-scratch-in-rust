//! Chapter 5: coins that name their buyer when they are spent twice.

use carbon::cli;
use carbon::error::Error;
use carbon::field::withdraw;
use carbon::offline::{
    Coin, Draft, Evening, Half, Pair, Question, Receipt, Request, Side, Stall,
    Verdict, name_bytes, xor,
};
use carbon::random::Random;
use carbon::rsa::SecretKey;

const PAIRS: usize = 8;

fn bank(random: &mut Random) -> SecretKey {
    SecretKey::generate(1024, random).unwrap()
}

fn stall(name: &str, bank: &SecretKey, pairs: usize) -> Stall {
    Stall {
        name: name.to_string(),
        key: bank.public.clone(),
        pairs,
        receipts: Vec::new(),
    }
}

/// A coin, spent at each of these stalls.
fn spend(
    bank: &SecretKey,
    coin: &Coin,
    stalls: &[&str],
    random: &mut Random,
) -> Vec<Receipt> {
    let mut receipts = Vec::new();
    for name in stalls {
        let mut stall = stall(name, bank, PAIRS);
        stall.sell(coin, random).unwrap();
        receipts.append(&mut stall.receipts);
    }
    receipts
}

#[test]
fn halves_by_pencil() {
    // 13 is 1101, 6 is 0110, and laid over each other they are 1011
    assert_eq!(13 ^ 6, 11);
    assert_eq!(6 ^ 11, 13);
    // the same left half would do for name 10, with 12 on the right
    assert_eq!(6 ^ 10, 12);
    // the shown run: the first bytes of pair 2 with seed 6
    assert_eq!((0xc3af4013u32 ^ 0xa1ce2b76).to_be_bytes(), *b"bake");
}

#[test]
fn two_halves_make_a_name_and_one_does_not() {
    let mut random = Random::seeded(1);
    let name = name_bytes("baker").unwrap();
    let mut ones = [0u32; 2];
    for _ in 0..400 {
        let pair = Pair::new(&name, &mut random).unwrap();
        assert_eq!(pair.name(), name);
        for (n, half) in [&pair.left, &pair.right].into_iter().enumerate() {
            ones[n] += half.bytes.iter().map(|b| b.count_ones()).sum::<u32>();
        }
    }
    // 400 halves of 256 bits: half of the bits should be ones
    for ones in ones {
        assert!(ones.abs_diff(51_200) < 800, "{ones}");
    }
    assert_eq!(name_bytes(&"x".repeat(33)), Err(Error::WrongLength));
    assert!(name_bytes(&"x".repeat(32)).is_ok());
}

#[test]
fn without_filler_a_name_can_be_guessed() {
    let mut random = Random::seeded(2);
    let name = name_bytes("baker").unwrap();
    let pair = Pair::new(&name, &mut random).unwrap();
    // Somebody has the left half and the closed right box, and tries names.
    let guess = |filler: [u8; 32], closed: [u8; 48]| {
        ["teacher", "drummer", "baker", "gardener"]
            .into_iter()
            .find(|name| {
                let bytes = xor(&pair.left.bytes, &name_bytes(name).unwrap());
                Half { bytes, filler }.close() == closed
            })
    };
    let bare = Half {
        filler: [0; 32],
        ..pair.right.clone()
    };
    assert_eq!(guess([0; 32], bare.close()), Some("baker"));
    assert_eq!(guess([0; 32], pair.right.close()), None);
}

#[test]
fn once_gives_no_name_and_twice_does() {
    let mut random = Random::seeded(3);
    let bank = bank(&mut random);
    let key = &bank.public;
    let (_, coin) = withdraw(&bank, "baker", PAIRS, 4, &mut random).unwrap();
    let receipts =
        spend(&bank, &coin, &["lemonade", "books", "cakes"], &mut random);
    let mut evening = Evening::default();
    let mut hand_in = |stall: &str, receipt: &Receipt| {
        evening.hand_in(key, PAIRS, stall, receipt)
    };
    assert_eq!(hand_in("lemonade", &receipts[0]), Ok(Verdict::New));
    let baker = Ok(Verdict::SpentTwiceBy("baker".to_string()));
    assert_eq!(hand_in("books", &receipts[1]), baker);
    assert_eq!(hand_in("cakes", &receipts[2]), baker);
    // the same receipt again, from its own stall and from another one
    assert_eq!(hand_in("lemonade", &receipts[0]), Ok(Verdict::SameReceipt));
    assert_eq!(hand_in("books", &receipts[0]), Err(Error::WrongName));
}

#[test]
fn a_stall_knows_its_own_coins() {
    let mut random = Random::seeded(4);
    let bank = bank(&mut random);
    let (_, coin) = withdraw(&bank, "baker", PAIRS, 3, &mut random).unwrap();
    let mut stall = stall("lemonade", &bank, PAIRS);
    assert_eq!(stall.sell(&coin, &mut random), Ok(()));
    let again = stall.sell(&coin, &mut random);
    assert_eq!(again, Err(Error::AlreadySpent));
}

#[test]
fn a_changed_receipt_is_refused() {
    let mut random = Random::seeded(5);
    let bank = bank(&mut random);
    let key = &bank.public;
    let (_, coin) = withdraw(&bank, "baker", PAIRS, 3, &mut random).unwrap();
    let good = spend(&bank, &coin, &["lemonade"], &mut random).remove(0);
    assert_eq!(good.check(key, PAIRS), Ok(()));

    // A stall that has a receipt cannot spend the coin at another stall:
    // it lacks the halves that the new question asks for.
    let mut stolen = good.clone();
    stolen.question.stall = "books".to_string();
    assert_eq!(stolen.check(key, PAIRS), Err(Error::WrongHalf));

    let mut half = good.clone();
    half.answers[0].bytes[0] ^= 1;
    assert_eq!(half.check(key, PAIRS), Err(Error::WrongHalf));
    let mut filler = good.clone();
    filler.answers[0].filler[0] ^= 1;
    assert_eq!(filler.check(key, PAIRS), Err(Error::WrongHalf));
    let mut slip = good.clone();
    slip.slip[40] ^= 1;
    assert_eq!(slip.check(key, PAIRS), Err(Error::BadSignature));
    let mut fewer = good.clone();
    fewer.answers.pop();
    assert_eq!(fewer.check(key, PAIRS), Err(Error::WrongLength));
    assert_eq!(good.check(key, PAIRS + 1), Err(Error::WrongLength));
}

#[test]
fn the_bank_looks_at_what_is_opened() {
    let mut random = Random::seeded(6);
    let bank = bank(&mut random);
    let key = &bank.public;
    let name = name_bytes("baker").unwrap();
    let other = name_bytes("nobody").unwrap();
    let draft = |name, random: &mut Random| {
        Draft::new(key, name, PAIRS, random).unwrap()
    };
    let drafts: Vec<Draft> =
        (0..5).map(|_| draft(&name, &mut random)).collect();
    let envelopes: Vec<Vec<u8>> =
        drafts.iter().map(|d| d.envelope(key).unwrap()).collect();
    let request =
        Request::new(&name, PAIRS, envelopes.clone(), &mut random).unwrap();
    let mut opened = drafts.clone();
    let closed = opened.remove(request.kept);

    // another name, in one pair of one draft
    let mut lie = opened.clone();
    lie[2].pairs[3] = Pair::new(&other, &mut random).unwrap();
    assert_eq!(request.sign(&bank, &lie), Err(Error::WrongName));
    // the right name, but not what was in the envelope
    let mut swapped = opened.clone();
    swapped[2] = draft(&name, &mut random);
    assert_eq!(request.sign(&bank, &swapped), Err(Error::WrongEnvelope));
    // too few opened, and too few pairs
    assert_eq!(request.sign(&bank, &opened[1..]), Err(Error::WrongLength));
    let mut short = opened.clone();
    short[0].pairs.pop();
    assert_eq!(request.sign(&bank, &short), Err(Error::WrongName));

    let signed = request.sign(&bank, &opened).unwrap();
    let coin = closed.finish(key, &signed).unwrap();
    assert_eq!(coin.slip.len(), 32 + 96 * PAIRS);
    let none = Request::new(&name, PAIRS, vec![], &mut random);
    assert!(matches!(none, Err(Error::WrongLength)));
}

#[test]
fn the_bank_keeps_each_envelope_equally_often() {
    let mut random = Random::seeded(7);
    let name = name_bytes("baker").unwrap();
    let mut kept = [0u32; 20];
    for _ in 0..20_000 {
        let envelopes = vec![Vec::new(); 20];
        let request =
            Request::new(&name, PAIRS, envelopes, &mut random).unwrap();
        kept[request.kept] += 1;
    }
    for count in kept {
        assert!(count.abs_diff(1_000) < 150, "{count}");
    }
}

#[test]
fn a_false_name_that_slips_past_hides_the_cheat() {
    let mut random = Random::seeded(8);
    let bank = bank(&mut random);
    let key = &bank.public;
    let name = name_bytes("baker").unwrap();
    // The bank asks for the good draft, and the false one stays closed.
    let good = Draft::new(key, &name, PAIRS, &mut random).unwrap();
    let nobody = name_bytes("nobody").unwrap();
    let bad = Draft::new(key, &nobody, PAIRS, &mut random).unwrap();
    let envelopes =
        vec![good.envelope(key).unwrap(), bad.envelope(key).unwrap()];
    let mut request =
        Request::new(&name, PAIRS, envelopes, &mut random).unwrap();
    request.kept = 1;
    let signed = request.sign(&bank, &[good]).unwrap();
    let coin = bad.finish(key, &signed).unwrap();
    let receipts = spend(&bank, &coin, &["lemonade", "books"], &mut random);
    let found = receipts[0].name_with(&receipts[1]);
    assert_eq!(found, Some("nobody".to_string()));
}

#[test]
fn a_helping_stall_can_repeat_the_sides_when_pairs_are_few() {
    let mut random = Random::seeded(9);
    let bank = bank(&mut random);
    let (_, coin) = withdraw(&bank, "baker", 5, 2, &mut random).unwrap();
    let ask = |stall: &str, random: &mut Random| {
        let mut bytes = [0; 32];
        bytes.copy_from_slice(&random.bytes(32).unwrap());
        Question {
            stall: stall.to_string(),
            random: bytes,
        }
    };
    let mut tries = 0;
    for _ in 0..200 {
        let first = ask("lemonade", &mut random).sides(&coin.slip);
        loop {
            tries += 1;
            if ask("books", &mut random).sides(&coin.slip) == first {
                break;
            }
        }
    }
    // about 32 tries for five pairs
    assert!((5_000..8_000).contains(&tries), "{tries}");
}

#[test]
fn sides_are_even_and_depend_on_everything() {
    let mut random = Random::seeded(10);
    let slip = random.bytes(32 + 96 * 384).unwrap();
    let question = Question {
        stall: "lemonade".to_string(),
        random: [7; 32],
    };
    let sides = question.sides(&slip);
    assert_eq!(sides.len(), 384);
    let left = sides.iter().filter(|s| **s == Side::Left).count();
    assert!(left.abs_diff(192) < 50);
    let mut other = question.clone();
    other.stall = "books".to_string();
    assert_ne!(other.sides(&slip), sides);
    let mut other = question.clone();
    other.random[31] ^= 1;
    assert_ne!(other.sides(&slip), sides);
    assert!(question.sides(&[]).is_empty());
}

#[test]
fn the_commands() {
    let run = |word: &str| {
        cli::run(&[word, "--seed", "6"].map(String::from)).unwrap()
    };
    let twice = run("twice");
    assert!(twice.contains("from lemonade: a new coin"));
    assert!(twice.ends_with("from books: spent twice by: baker"));
}
