//! Chapter 6: SHA-256, curves, smaller coins, and the proof of sameness.

use carbon::big::Big;
use carbon::cli;
use carbon::curve::{Curve, Point};
use carbon::ecash::{BankKey, cover, secret_number, slip_point, uncover};
use carbon::error::Error;
use carbon::hex::{from_hex, to_hex};
use carbon::random::Random;
use carbon::sameness::{
    Proof, answer, check, check_coin, first_points, key_from_two, prove,
    prove_with, question, trace,
};
use carbon::sha256::sha256;

fn big(n: u64) -> Big {
    Big::from_u64(n)
}

fn at(x: u64, y: u64) -> Point {
    Point::At {
        x: big(x),
        y: big(y),
    }
}

/// The point of the small curve that lies `n` steps from zero.
fn step(n: u64) -> Point {
    let curve = Curve::tiny();
    curve.times(&big(n % 19), &curve.start)
}

/// The blocks of a file of published values, each with its title.
fn blocks(file: &str) -> Vec<(&str, &str)> {
    let blocks = file.split("\n# ").skip(1);
    blocks.map(|b| b.split_once('\n').unwrap()).collect()
}

fn value<'a>(block: &'a str, name: &str) -> &'a str {
    block
        .lines()
        .find_map(|l| l.strip_prefix(name)?.strip_prefix(" = "))
        .unwrap_or_else(|| panic!("no {name}"))
}

fn number(block: &str, name: &str) -> Big {
    Big::from_hex(value(block, name)).unwrap()
}

fn point(block: &str, name: &str) -> Point {
    let bytes = from_hex(value(block, name)).unwrap();
    let point = Point::from_bytes(&Curve::secp256k1(), &bytes).unwrap();
    assert_eq!(point.to_bytes().unwrap(), bytes);
    point
}

fn fingerprint(data: &[u8]) -> String {
    to_hex(&sha256(data))
}

/// "abc" and the text of 56 letters:
/// https://csrc.nist.gov/csrc/media/projects/cryptographic-standards-and-guidelines/documents/examples/sha256.pdf
#[test]
fn sha256_gives_the_published_fingerprints() {
    assert_eq!(
        fingerprint(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        fingerprint(
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
        ),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
}

/// Every length from 0 to 199 bytes, so that the filling is tried at all
/// the edges of a block. The expected value is from Python's hashlib.
#[test]
fn sha256_at_every_length() {
    let data: Vec<u8> = (0..200).collect();
    let all: Vec<u8> = (0..200).flat_map(|n| sha256(&data[..n])).collect();
    assert_eq!(
        fingerprint(&all),
        "ba7b0fcea7d10c06b855b43d2b4dce1e3e842fff6be0acefb0faf4f2dd05bb47"
    );
}

#[test]
fn the_small_curve_has_19_points() {
    let curve = Curve::tiny();
    let mut on_it = vec![Point::Zero];
    for x in 0..17 {
        for y in 0..17 {
            if curve.contains(&at(x, y)) {
                on_it.push(at(x, y));
            }
        }
    }
    assert_eq!(on_it.len(), 19);
    // walking from the start meets each of them once
    for n in 0..19 {
        assert_eq!(on_it.iter().filter(|p| **p == step(n)).count(), 1);
    }
    assert_eq!(step(18), at(5, 16));
    assert_eq!(curve.add(&step(18), &curve.start), Point::Zero);
    assert!(!curve.contains(&at(8, 1)));
    assert_eq!(curve.at_x(&big(8)), None);
    assert_eq!(curve.at_x(&big(9)), Some(at(9, 16)));
    assert_eq!(curve.at_x(&big(17)), None);
}

#[test]
fn adding_points_adds_their_steps() {
    let curve = Curve::tiny();
    assert_eq!(curve.add(&at(5, 1), &at(6, 3)), at(10, 6));
    assert_eq!(curve.add(&at(5, 1), &at(5, 1)), at(6, 3));
    for i in 0..19 {
        for j in 0..19 {
            assert_eq!(curve.add(&step(i), &step(j)), step(i + j));
            assert_eq!(curve.sub(&step(i), &step(j)), step(i + 19 - j));
            assert_eq!(curve.times(&big(j), &step(i)), step(i * j));
        }
    }
}

#[test]
fn the_large_curve_goes_round_too() {
    let curve = Curve::secp256k1();
    assert!(curve.contains(&curve.start));
    assert_eq!(curve.times(&curve.steps, &curve.start), Point::Zero);
    let last = curve.steps.sub(&Big::one());
    assert_eq!(curve.times(&last, &curve.start), curve.mirror(&curve.start));
    let (a, b) = (big(123_456_789), big(987_654_321));
    assert_eq!(
        curve.add(
            &curve.times(&a, &curve.start),
            &curve.times(&b, &curve.start)
        ),
        curve.times(&a.add(&b), &curve.start)
    );
}

#[test]
fn bytes_that_are_no_point_are_refused() {
    let curve = Curve::secp256k1();
    let good = curve.start.to_bytes().unwrap();
    assert_eq!(Point::from_bytes(&curve, &good), Ok(curve.start.clone()));
    assert_eq!(curve.start.to_long_bytes().unwrap().len(), 65);
    let mut first = good.clone();
    first[0] = 4;
    assert_eq!(Point::from_bytes(&curve, &first), Err(Error::BadPoint));
    for wrong in [&good[..32], &[&good[..], &[0]].concat()] {
        assert_eq!(Point::from_bytes(&curve, wrong), Err(Error::WrongLength));
    }
    assert_eq!(Point::from_bytes(&curve, &[]), Err(Error::BadPoint));
    // an x past the clock, and one that no point has
    let too_large = [&[2][..], &[0xff; 32]].concat();
    assert_eq!(Point::from_bytes(&curve, &too_large), Err(Error::BadPoint));
    let mut five = [0; 33];
    (five[0], five[32]) = (2, 5);
    assert_eq!(Point::from_bytes(&curve, &five), Err(Error::BadPoint));
    assert_eq!(Point::Zero.to_bytes(), Err(Error::BadPoint));
}

#[test]
fn the_pencil_coin() {
    let curve = Curve::tiny();
    let bank = BankKey::new(&curve, big(7)).unwrap();
    assert_eq!(bank.public, at(0, 6));
    let slip = at(9, 16);
    let envelope = cover(&curve, &slip, &big(8));
    assert_eq!(envelope, at(16, 4));
    let signed = bank.sign(&curve, &envelope).unwrap();
    assert_eq!(signed, at(3, 16));
    let coin = uncover(&curve, &bank.public, &signed, &big(8));
    assert_eq!(coin, at(10, 11));
    assert_eq!(bank.check(&curve, &slip, &coin), Ok(()));
}

#[test]
fn every_key_slip_and_secret_on_the_small_curve() {
    let curve = Curve::tiny();
    for k in 1..19 {
        let bank = BankKey::new(&curve, big(k)).unwrap();
        for (slip, r) in (1..19).flat_map(|s| (1..19).map(move |r| (s, r))) {
            let envelope = cover(&curve, &step(slip), &big(r));
            if envelope == Point::Zero {
                let refused = bank.sign(&curve, &envelope);
                assert_eq!(refused, Err(Error::BadPoint));
                continue;
            }
            let signed = bank.sign(&curve, &envelope).unwrap();
            let coin = uncover(&curve, &bank.public, &signed, &big(r));
            for other in 1..19 {
                let good = bank.check(&curve, &step(other), &coin).is_ok();
                assert_eq!(good, other == slip);
            }
        }
    }
}

/// Whatever envelope the bank sees, each slip could be inside, with one
/// secret number for each.
#[test]
fn an_envelope_fits_every_slip() {
    let curve = Curve::tiny();
    for slip in 1..19 {
        let fits = |r: &u64| cover(&curve, &step(slip), &big(*r)) == at(16, 4);
        assert_eq!((0..19).filter(fits).count(), 1);
    }
}

#[test]
fn a_full_size_coin() {
    let curve = Curve::secp256k1();
    let mut random = Random::seeded(1);
    let bank = BankKey::generate(&curve, &mut random).unwrap();
    let slip = slip_point(&curve, b"a serial number").unwrap();
    let secret = secret_number(&curve, &mut random).unwrap();
    let envelope = cover(&curve, &slip, &secret);
    let signed = bank.sign(&curve, &envelope).unwrap();
    let coin = uncover(&curve, &bank.public, &signed, &secret);
    assert_eq!(bank.check(&curve, &slip, &coin), Ok(()));
    let other = slip_point(&curve, b"another number").unwrap();
    let refused = Err(Error::BadSignature);
    assert_eq!(bank.check(&curve, &other, &coin), refused);
    assert_eq!(bank.check(&curve, &slip, &signed), refused);
    // off the curve, and the zero point
    assert_eq!(bank.sign(&curve, &at(1, 1)), Err(Error::BadPoint));
    assert_eq!(bank.sign(&curve, &Point::Zero), Err(Error::BadPoint));
    assert!(BankKey::new(&curve, Big::zero()).is_err());
    assert!(BankKey::new(&curve, curve.steps.clone()).is_err());
}

/// Why a slip is hashed to a point: whoever knows how many steps lead to
/// the point can sign it without the bank.
#[test]
fn a_slip_with_known_steps_can_be_forged() {
    let curve = Curve::secp256k1();
    let bank = BankKey::generate(&curve, &mut Random::seeded(2)).unwrap();
    let slip = curve.times(&big(5), &curve.start);
    let forged = curve.times(&big(5), &bank.public);
    assert_eq!(bank.check(&curve, &slip, &forged), Ok(()));
}

#[test]
fn the_pencil_proof() {
    // key 7, nonce 4, question 9, on the envelope (16, 4)
    let curve = Curve::tiny();
    let (bank, envelope, signed) = (at(0, 6), at(16, 4), at(3, 16));
    let nonce = [
        curve.times(&big(4), &curve.start),
        curve.times(&big(4), &envelope),
    ];
    assert_eq!(nonce, [at(3, 1), at(9, 1)]);
    let reply = |question, key| Proof {
        question: big(question),
        answer: answer(&curve, &big(4), &big(question), &big(key)),
    };
    let proof = reply(9, 7);
    assert_eq!(proof.answer, big(10));
    let points = first_points(&curve, &bank, &envelope, &signed, &proof);
    assert_eq!(points, nonce);
    assert_eq!(curve.times(&big(10), &curve.start), at(7, 11));
    assert_eq!(curve.times(&big(9), &bank), at(16, 13));
    assert_eq!(curve.times(&big(10), &envelope), at(10, 11));
    assert_eq!(curve.times(&big(9), &signed), at(6, 3));

    // the same nonce with question 11 gives the key away
    let second = reply(11, 7);
    assert_eq!(second.answer, big(5));
    assert_eq!(key_from_two(&curve, &second, &proof), Some(big(7)));
    assert_eq!(key_from_two(&curve, &proof, &proof), None);

    // A bank that signed with key 9 needs two answers at once.
    let marked = at(10, 6);
    let start =
        |proof: &Proof| first_points(&curve, &bank, &envelope, &marked, proof);
    assert_eq!(reply(9, 9).answer, big(9));
    assert_eq!(start(&reply(9, 7))[0], nonce[0]);
    assert_ne!(start(&reply(9, 7))[1], nonce[1]);
    assert_eq!(start(&reply(9, 9))[1], nonce[1]);
    assert_ne!(start(&reply(9, 9))[0], nonce[0]);
    // It can prepare for question 1, with 2 copies of the envelope.
    let guessed = [at(3, 1), at(0, 6)];
    let proof = reply(1, 7);
    assert_eq!(proof.answer, big(11));
    assert_eq!(start(&proof), guessed);
}

/// A bank that signed with key 9 and has published key 7 can prepare for
/// one question. Of the 19 possible questions, no more than one suits it.
#[test]
fn a_cheating_bank_survives_one_question_in_19() {
    let curve = Curve::tiny();
    let (bank, envelope, signed) = (step(7), step(13), step(9 * 13));
    for (one, two) in (0..19).flat_map(|a| (0..19).map(move |b| (a, b))) {
        let start = [step(one), curve.times(&big(two), &envelope)];
        let survives = |question: &u64| {
            (0..19).any(|answer| {
                let proof = Proof {
                    question: big(*question),
                    answer: big(answer),
                };
                first_points(&curve, &bank, &envelope, &signed, &proof) == start
            })
        };
        assert_eq!((0..19).filter(survives).count(), 1);
    }
}

#[test]
fn the_marked_pencil_coin() {
    let curve = Curve::tiny();
    let usual = BankKey::new(&curve, big(7)).unwrap();
    let special = BankKey::new(&curve, big(9)).unwrap();
    let (slip, envelope) = (at(9, 16), at(16, 4));
    let signed = special.sign(&curve, &envelope).unwrap();
    assert_eq!(signed, at(10, 6));
    let coin = uncover(&curve, &usual.public, &signed, &big(8));
    assert_eq!(coin, at(3, 1));
    assert!(usual.check(&curve, &slip, &coin).is_err());
    let found = trace(&curve, &usual, &special, &slip, &coin);
    assert_eq!(found, Ok(envelope));
}

#[test]
fn proofs_that_must_fail() {
    let curve = Curve::secp256k1();
    let mut random = Random::seeded(3);
    let usual = BankKey::generate(&curve, &mut random).unwrap();
    let special = BankKey::generate(&curve, &mut random).unwrap();
    let slip = slip_point(&curve, b"slip").unwrap();
    let secret = secret_number(&curve, &mut random).unwrap();
    let envelope = cover(&curve, &slip, &secret);
    let bad = Err(Error::BadProof);

    let signed = usual.sign(&curve, &envelope).unwrap();
    let proof = prove(&curve, &usual, &envelope, &signed).unwrap();
    let board = &usual.public;
    assert_eq!(check(&curve, board, &envelope, &signed, &proof), Ok(()));
    let coin = uncover(&curve, board, &signed, &secret);
    assert_eq!(
        check_coin(&curve, board, &slip, &coin, &secret, &proof),
        Ok(())
    );
    assert_eq!(check(&curve, board, &slip, &signed, &proof), bad);
    assert_eq!(check(&curve, board, &envelope, &slip, &proof), bad);
    let mut changed = proof.clone();
    changed.answer = changed.answer.add(&Big::one()).on(&curve.steps);
    assert_eq!(check(&curve, board, &envelope, &signed, &changed), bad);
    let mut long = proof.clone();
    long.answer = long.answer.add(&curve.steps);
    assert_eq!(check(&curve, board, &envelope, &signed, &long), bad);
    assert_eq!(
        check(&curve, board, &Point::Zero, &signed, &proof),
        Err(Error::BadPoint)
    );

    // signed with the special key, whichever key then makes the proof
    let marked = special.sign(&curve, &envelope).unwrap();
    for key in [&usual, &special] {
        let proof = prove(&curve, key, &envelope, &marked).unwrap();
        assert_eq!(check(&curve, board, &envelope, &marked, &proof), bad);
    }
    // a visitor who was shown the special point notices nothing
    let proof = prove(&curve, &special, &envelope, &marked).unwrap();
    let shown = &special.public;
    assert_eq!(check(&curve, shown, &envelope, &marked, &proof), Ok(()));
}

#[test]
fn two_proofs_with_one_nonce_give_the_key_away() {
    let curve = Curve::secp256k1();
    let secret = big(0x1234_5678_9abc_def0);
    let bank = BankKey::new(&curve, secret.clone()).unwrap();
    let nonce = secret_number(&curve, &mut Random::seeded(4)).unwrap();
    let proofs = [b"one", b"two"].map(|slip| {
        let envelope = slip_point(&curve, slip).unwrap();
        let signed = bank.sign(&curve, &envelope).unwrap();
        let once = prove_with(&curve, &bank, &envelope, &signed, &nonce);
        (
            once.unwrap(),
            prove(&curve, &bank, &envelope, &signed).unwrap(),
        )
    });
    let [(a, own_a), (b, own_b)] = &proofs;
    assert_eq!(key_from_two(&curve, a, b), Some(secret.clone()));
    // the rule's own nonces differ, and the same sum gives nonsense
    assert_ne!(key_from_two(&curve, own_a, own_b), Some(secret));
}

#[test]
fn the_published_coins() {
    let curve = Curve::secp256k1();
    let mut seen = 0;
    for (title, block) in blocks(include_str!("data/cashu-nut00.txt")) {
        let slip = |name: &str| {
            let bytes = from_hex(value(block, name)).unwrap();
            slip_point(&curve, &bytes).unwrap()
        };
        if title.starts_with("hash to curve") {
            assert_eq!(slip("message"), point(block, "point"));
        } else if title.starts_with("blinded message") {
            let envelope = cover(&curve, &slip("x"), &number(block, "r"));
            assert_eq!(envelope, point(block, "B_"));
        } else {
            let bank = BankKey::new(&curve, number(block, "k")).unwrap();
            let signed = bank.sign(&curve, &point(block, "B_"));
            assert_eq!(signed, Ok(point(block, "C_")));
        }
        seen += 1;
    }
    assert_eq!(seen, 7);
}

#[test]
fn the_published_proofs() {
    let curve = Curve::secp256k1();
    let file = blocks(include_str!("data/cashu-nut12.txt"));
    assert_eq!(file.len(), 4);
    let proof = |block: &str| Proof {
        question: number(block, "e"),
        answer: number(block, "s"),
    };

    let block = file[0].1;
    let points = ["R1", "R2", "K", "C_"].map(|name| point(block, name));
    let hash = question([&points[0], &points[1], &points[2], &points[3]]);
    assert_eq!(hash, Ok(number(block, "hash")));

    let block = file[1].1;
    let bank = BankKey::new(&curve, number(block, "a")).unwrap();
    assert_eq!(bank.public, point(block, "A"));
    let (envelope, signed) = (point(block, "B_"), point(block, "C_"));
    let ours = prove(&curve, &bank, &envelope, &signed);
    assert_eq!(ours, Ok(proof(block)));

    let block = file[2].1;
    let (envelope, signed) = (point(block, "B_"), point(block, "C_"));
    let bank = point(block, "A");
    let good = check(&curve, &bank, &envelope, &signed, &proof(block));
    assert_eq!(good, Ok(()));

    let block = file[3].1;
    let slip = slip_point(&curve, value(block, "secret").as_bytes()).unwrap();
    let good = check_coin(
        &curve,
        &point(block, "A"),
        &slip,
        &point(block, "C"),
        &number(block, "r"),
        &proof(block),
    );
    assert_eq!(good, Ok(()));
}

#[test]
fn the_commands() {
    let run = |line: &str| {
        let words: Vec<String> = line.split(' ').map(str::to_string).collect();
        cli::run(&words)
    };
    assert!(run("points").unwrap().contains("19  zero"));
    let story = run("points 9 8").unwrap();
    assert!(story.contains("bank     sees (16, 4), sends back (3, 16)"));
    assert!(story.ends_with("slip 9: signed by this bank"));
    // no point has x = 8, and nobody needs a secret of 0 or 19
    for wrong in ["points 8 8", "points 9 0", "points 9 19", "points 17 1"] {
        assert!(run(wrong).is_err());
    }
    // (5, 16) is step 18, and one more step is zero
    assert!(run("points 5 1").is_err());

    let coin = run("smallcoin --seed 6").unwrap();
    assert!(coin.contains("this slip: good"));
    assert!(coin.ends_with("one bit changed: the signature is not good"));
    let marked = run("marked --seed 6").unwrap();
    assert!(marked.contains("visitor 3  the proof is not good"));
    assert_eq!(marked.matches("the proof is good").count(), 4);
    assert_eq!(marked.matches("MARKED, sold to visitor 3").count(), 1);
}

#[test]
fn bytes_of_the_two_coins() {
    let words = ["sizes", "--seed", "6"].map(str::to_string);
    let sizes = cli::run(&words).unwrap();
    let row = sizes.lines().find(|line| line.starts_with("coin")).unwrap();
    let cells: Vec<&str> = row.split_whitespace().collect();
    assert_eq!(cells, ["coin", "288", "65"]);
}
