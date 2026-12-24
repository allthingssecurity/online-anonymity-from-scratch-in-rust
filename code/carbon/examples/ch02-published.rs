//! Chapter 2: our sums against numbers that others have published.

use carbon::big::Big;
use carbon::error::Error;
use carbon::rsa::SecretKey;

fn main() -> Result<(), Error> {
    // Rivest, Shamir and Adleman, 1978, section VIII.
    // https://people.csail.mit.edu/rivest/Rsapaper.pdf
    let coded = [948, 2342, 1084, 1444, 2663, 2390, 778, 774, 219, 1655];
    let plain = [920, 1900, 112, 1200, 718, 505, 1100, 2015, 13, 500];
    let (p, q) = (Big::from_u64(47), Big::from_u64(59));
    let key = SecretKey::from_primes(&p, &q, 17)?;
    let mut same = 0;
    for (c, p) in coded.into_iter().zip(plain) {
        let ours = key.raw_sign(&Big::from_u64(c))?;
        same += (ours == Big::from_u64(p)) as u32;
    }
    println!("1978 paper, clock of {} hours", key.public.n);
    println!("  same numbers: {same} of {}", plain.len());

    let file = include_str!("../tests/data/nist-rsasp1.txt");
    let (mut same, mut refused, mut wrong) = (0, 0, 0);
    let mut bits = 0;
    for block in file.split("# COUNT ").skip(1) {
        let n = Big::from_hex(value(block, "n"))?;
        let d = Big::from_hex(value(block, "d"))?;
        let message = Big::from_hex(value(block, "EM"))?;
        bits = n.bits();
        let key = SecretKey::from_numbers(n, Big::from_u64(65537), d)?;
        match (key.raw_sign(&message), value(block, "S")) {
            (Err(Error::TooLarge), "fail") => refused += 1,
            (Ok(ours), theirs) if ours.to_hex() == no_zeros(theirs) => {
                same += 1
            }
            _ => wrong += 1,
        }
    }
    println!("NIST, clocks of {bits} bits");
    println!("  same signatures: {same}");
    println!("  refused as too large, as NIST says: {refused}");
    println!("  different: {wrong}");
    Ok(())
}

fn value<'a>(block: &'a str, name: &str) -> &'a str {
    block
        .lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(" = "))
        .unwrap_or("")
}

fn no_zeros(hex: &str) -> &str {
    hex.trim_start_matches('0')
}
