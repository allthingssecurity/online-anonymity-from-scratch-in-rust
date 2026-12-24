//! Chapter 2: big numbers, primes, keys, signing and checking.

use carbon::big::Big;
use carbon::cli;
use carbon::error::Error;
use carbon::hex::{from_hex, short, to_hex};
use carbon::prime::{is_prime, random_prime, small_primes, smallest_divisor};
use carbon::random::Random;
use carbon::rsa::{PublicKey, SecretKey};
use carbon::small;

fn big(n: u64) -> Big {
    Big::from_u64(n)
}

fn hex(text: &str) -> Big {
    Big::from_hex(text).unwrap()
}

/// The value after `name = ` in one block of a file of published values.
fn value<'a>(block: &'a str, name: &str) -> &'a str {
    block
        .lines()
        .find_map(|l| l.strip_prefix(name)?.strip_prefix(" = "))
        .unwrap_or_else(|| panic!("no {name}"))
}

#[test]
fn sums_with_carries_as_on_paper() {
    let max = big(u64::MAX);
    assert_eq!(max.add(&big(1)).limbs(), [0, 1]);
    assert_eq!(max.add(&big(1)).sub(&big(1)), max);
    // 12 × 13 = 156, with limbs as the digits
    let twelve = Big::from_limbs(vec![2, 1]);
    let thirteen = Big::from_limbs(vec![3, 1]);
    assert_eq!(twelve.mul(&thirteen).limbs(), [6, 5, 1]);
    assert_eq!(max.mul(&max).limbs(), [1, u64::MAX - 1]);
    assert!(Big::from_limbs(vec![0, 0]).is_zero());
}

#[test]
fn division_puts_back_together() {
    let mut random = Random::seeded(1);
    for i in 0..2000 {
        let n = random.bits(i % 700).unwrap();
        let d = random.bits(i % 311 + 1).unwrap().add(&big(1));
        let (times, left) = n.divrem(&d);
        assert!(left < d);
        assert_eq!(times.mul(&d).add(&left), n);
    }
}

#[test]
fn division_where_the_guess_is_too_large() {
    // limbs of all ones and lone top bits push the guess off
    let edges = [0, 1, 1 << 63, (1 << 63) - 1, u64::MAX - 1, u64::MAX];
    for a in edges {
        for b in edges {
            for c in edges {
                let n = Big::from_limbs(vec![a, b, c, a, b]);
                for d in [vec![c, a, b], vec![a, 1 << 63], vec![b, 1]] {
                    let d = Big::from_limbs(d);
                    if !d.is_zero() {
                        let (times, left) = n.divrem(&d);
                        assert!(left < d);
                        assert_eq!(times.mul(&d).add(&left), n);
                    }
                }
            }
        }
    }
}

#[test]
#[should_panic(expected = "division by zero")]
fn division_by_zero_panics() {
    big(5).divrem(&Big::zero());
}

#[test]
fn big_and_small_clocks_agree() {
    for clock in 2..60 {
        for a in 0..clock {
            let undo = big(a).inverse_on(&big(clock));
            assert_eq!(undo, small::inverse(a, clock).map(big));
            for exp in 0..12 {
                assert_eq!(
                    big(a).pow_on(&big(exp), &big(clock)),
                    big(small::pow(a, exp, clock))
                );
            }
        }
    }
}

#[test]
fn undo_numbers_of_large_numbers() {
    let mut random = Random::seeded(2);
    let clock = random_prime(256, &mut random).unwrap();
    for _ in 0..50 {
        let a = random.below(&clock).unwrap().add(&Big::one()).on(&clock);
        if let Some(undo) = a.inverse_on(&clock) {
            assert!(undo < clock);
            assert_eq!(a.mul_on(&undo, &clock), Big::one());
        }
    }
}

#[test]
fn numbers_as_text_and_bytes() {
    let n = hex("1f00000000000000000000000000000001");
    assert_eq!(n.to_hex(), "1f00000000000000000000000000000001");
    assert_eq!(n.to_string(), "1f000000…00000001");
    assert_eq!(Big::zero().to_hex(), "0");
    assert_eq!(big(23).bits(), 5);
    assert_eq!(Big::from_bytes(&[0, 1, 2]), big(258));
    assert_eq!(big(258).to_bytes(3), Ok(vec![0, 1, 2]));
    assert_eq!(big(258).to_bytes(1), Err(Error::TooLarge));
    assert!(Big::from_hex("").is_err());
    assert!(Big::from_hex("12g4").is_err());
    assert_eq!(from_hex("0aff"), Ok(vec![10, 255]));
    assert!(from_hex("abc").is_err());
    assert!(from_hex("zz").is_err());
    assert_eq!(to_hex(&[10, 255]), "0aff");
    assert_eq!(short("abc"), "abc");
}

#[test]
fn random_numbers_stay_below_and_reach_everything() {
    let mut random = Random::seeded(3);
    let mut seen = [0; 33];
    for _ in 0..33_000 {
        let n = random.below(&big(33)).unwrap();
        seen[n.limbs().first().copied().unwrap_or(0) as usize] += 1;
    }
    assert!(seen.iter().all(|&count| (850..1150).contains(&count)));
    assert!(random.below(&big(1)).unwrap().is_zero());
}

#[test]
fn the_system_gives_different_bytes_and_a_seed_the_same() {
    let mut system = Random::system().unwrap();
    assert_ne!(system.bytes(32), system.bytes(32));
    assert_eq!(system.describe(), "random: system");
    let mut one = Random::seeded(7);
    let mut two = Random::seeded(7);
    assert_eq!(one.bytes(32), two.bytes(32));
    assert_eq!(one.describe(), "random: seed 7");
}

#[test]
fn the_prime_test_agrees_with_trial_division() {
    let mut random = Random::seeded(4);
    let small = small_primes(3000);
    assert_eq!(small[..6], [2, 3, 5, 7, 11, 13]);
    for n in 0..3000 {
        let tested = is_prime(&big(n), &mut random).unwrap();
        assert_eq!(tested, small.contains(&n), "{n}");
    }
    // products that fool simpler tests
    for n in [561, 41_041, 825_265, 321_197_185] {
        assert!(!is_prime(&big(n), &mut random).unwrap());
    }
    // 2^127 - 1 is a prime, 2^129 - 1 is not
    let m127 = hex("7fffffffffffffffffffffffffffffff");
    assert!(is_prime(&m127, &mut random).unwrap());
    let m129 = hex("1ffffffffffffffffffffffffffffffff");
    assert!(!is_prime(&m129, &mut random).unwrap());
}

#[test]
fn splitting_a_small_clock() {
    assert_eq!(smallest_divisor(33), (3, 2));
    assert_eq!(smallest_divisor(1019 * 1021), (1019, 1018));
    assert_eq!(smallest_divisor(13).0, 13);
}

#[test]
fn the_pencil_key() {
    let key = SecretKey::from_primes(&big(3), &big(11), 3).unwrap();
    assert_eq!(key.public.n, big(33));
    assert!(key.to_text().ends_with("\nd 7\n"));
    assert_eq!(key.raw_sign(&big(5)), Ok(big(14)));
    assert_eq!(key.public.raw_open(&big(14)), Ok(big(5)));
}

#[test]
fn the_example_of_the_first_paper() {
    // Rivest, Shamir and Adleman, "A Method for Obtaining Digital
    // Signatures and Public-Key Cryptosystems", 1978, section VIII.
    // https://people.csail.mit.edu/rivest/Rsapaper.pdf
    let plain = [920, 1900, 112, 1200, 718, 505, 1100, 2015, 13, 500];
    let coded = [948, 2342, 1084, 1444, 2663, 2390, 778, 774, 219, 1655];
    let key = SecretKey::from_primes(&big(47), &big(59), 17).unwrap();
    assert_eq!(key.public.n, big(2773));
    assert!(key.to_text().ends_with("\nd 9d\n")); // 157
    for (p, c) in plain.into_iter().zip(coded) {
        assert_eq!(key.public.raw_open(&big(p)), Ok(big(c)));
        assert_eq!(key.raw_sign(&big(c)), Ok(big(p)));
    }
}

#[test]
fn the_published_signatures_of_nist() {
    let file = include_str!("data/nist-rsasp1.txt");
    let (mut signed, mut refused) = (0, 0);
    for block in file.split("# COUNT ").skip(1) {
        let [n, d, em] = ["n", "d", "EM"].map(|v| hex(value(block, v)));
        // The file has no e. All its keys use the usual one.
        let key = SecretKey::from_numbers(n, big(65537), d).unwrap();
        if value(block, "S") == "fail" {
            assert_eq!(key.raw_sign(&em), Err(Error::TooLarge));
            refused += 1;
        } else {
            let signature = hex(value(block, "S"));
            assert_eq!(key.raw_sign(&em).as_ref(), Ok(&signature));
            assert_eq!(key.public.raw_open(&signature), Ok(em));
            signed += 1;
        }
    }
    println!("signed {signed}, refused {refused}");
    assert_eq!(signed + refused, 30);
}

#[test]
fn the_published_test_keys() {
    let file = include_str!("data/rfc9500-rsa.txt");
    let mut keys = 0;
    for block in file.split("# testRSA").skip(1) {
        let [n, d, p, q] = ["n", "d", "p", "q"].map(|v| hex(value(block, v)));
        let made = SecretKey::from_primes(&p, &q, 65537).unwrap();
        assert_eq!(made.public.n, n);
        let given = SecretKey::from_numbers(n, big(65537), d).unwrap();
        let slip = big(5);
        assert_eq!(made.raw_sign(&slip), given.raw_sign(&slip));
        keys += 1;
    }
    assert_eq!(keys, 3);
}

#[test]
fn a_new_key_signs_and_a_changed_signature_opens_to_something_else() {
    let mut random = Random::seeded(5);
    let key = SecretKey::generate(512, &mut random).unwrap();
    assert_eq!(key.public.n.bits(), 512);
    let signature = key.raw_sign(&big(5)).unwrap();
    assert_eq!(key.public.raw_open(&signature), Ok(big(5)));
    let changed = signature.add(&Big::one()).on(&key.public.n);
    assert_ne!(key.public.raw_open(&changed), Ok(big(5)));
    let other = SecretKey::generate(512, &mut random).unwrap();
    assert_ne!(other.public.raw_open(&signature), Ok(big(5)));
    assert_eq!(key.raw_sign(&key.public.n), Err(Error::TooLarge));
    assert_eq!(key.public.raw_open(&key.public.n), Err(Error::TooLarge));
}

#[test]
fn small_keys_of_many_lengths_work() {
    let mut random = Random::seeded(6);
    for bits in (32..100).step_by(2) {
        let key = SecretKey::generate(bits, &mut random).unwrap();
        assert_eq!(key.public.n.bits(), bits);
        let signature = key.raw_sign(&big(5)).unwrap();
        assert_eq!(key.public.raw_open(&signature), Ok(big(5)));
    }
    for bits in [0, 30, 1023] {
        assert!(SecretKey::generate(bits, &mut random).is_err());
    }
}

#[test]
fn key_files_and_bad_keys() {
    let key = SecretKey::generate(128, &mut Random::seeded(8)).unwrap();
    let again = SecretKey::from_text(&key.to_text()).unwrap();
    assert_eq!(again.to_text(), key.to_text());
    let public = PublicKey::from_text(&key.public.to_text()).unwrap();
    assert_eq!(public, key.public);
    for text in [
        "",
        "hello",
        "carbon public key\nn 21\n",
        "carbon public key\nn 21\ne zz\n",
        "carbon public key\nn 0\ne 3\n",
        "carbon public key\nn 20\ne 3\n",
        "carbon public key\nn 21\ne 0\n",
    ] {
        assert!(PublicKey::from_text(text).is_err(), "{text}");
    }
    assert!(SecretKey::from_text("carbon secret key\nn 21\ne 3\nd 6").is_err());
    assert!(SecretKey::from_text("carbon secret key\nn 21\ne 3\nd 7").is_ok());
    let three = big(3);
    assert!(SecretKey::from_primes(&three, &three, 3).is_err());
    // 3 divides 7 - 1, so it cannot be undone
    assert!(SecretKey::from_primes(&big(7), &big(11), 3).is_err());
}

#[test]
fn the_command_line() {
    let run = |words: &str| {
        let words: Vec<String> =
            words.split_whitespace().map(String::from).collect();
        cli::run(&words)
    };
    assert_eq!(run(""), Ok("carbon 0.1.0".to_string()));
    assert!(run("fly").is_err());
    assert!(run("keygen --seed").is_err());
    assert!(run("open no-such-file.public x").is_err());
    let name =
        std::env::temp_dir().join(format!("carbon-{}", std::process::id()));
    let name = name.to_str().unwrap();
    run(&format!("keygen --bits 256 --seed 1 {name}")).unwrap();
    run(&format!("sign {name}.secret 5 {name}.sig")).unwrap();
    let opened = run(&format!("open {name}.public {name}.sig")).unwrap();
    assert_eq!(opened, "the signature opens to 5");
    for end in ["public", "secret", "sig"] {
        std::fs::remove_file(format!("{name}.{end}")).unwrap();
    }
}
