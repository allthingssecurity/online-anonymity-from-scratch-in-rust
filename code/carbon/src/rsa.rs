//! RSA: keys made from two primes, signing, and checking.

use crate::big::Big;
use crate::error::Error;
use crate::prime::random_prime;
use crate::random::Random;

/// The number for everybody that nearly all RSA keys use.
pub const E: u64 = 65537;

/// What everybody has: a clock of `n` hours, and the exponent `e`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey {
    pub n: Big,
    pub e: Big,
}

/// What only the signer has: the exponent `d` that undoes `e`.
#[derive(Clone)]
pub struct SecretKey {
    pub public: PublicKey,
    d: Big,
}

impl PublicKey {
    /// Refuses numbers that no RSA key can have.
    pub fn new(n: Big, e: Big) -> Result<PublicKey, Error> {
        if n.is_even() || n < Big::from_u64(15) {
            return Err(Error::BadKey("its clock is wrong".to_string()));
        }
        if e.is_even() || e < Big::from_u64(3) || e >= n {
            return Err(Error::BadKey("its exponent is wrong".to_string()));
        }
        Ok(PublicKey { n, e })
    }

    /// The length of the clock number in bytes: 256 for 2048 bits.
    pub fn len_bytes(&self) -> usize {
        self.n.bits().div_ceil(8)
    }

    /// Open a signature: the number that was signed comes out.
    pub fn raw_open(&self, signature: &Big) -> Result<Big, Error> {
        if *signature >= self.n {
            return Err(Error::TooLarge);
        }
        Ok(signature.pow_on(&self.e, &self.n))
    }

    pub fn to_text(&self) -> String {
        format!(
            "carbon public key\nn {}\ne {}\n",
            self.n.to_hex(),
            self.e.to_hex()
        )
    }

    pub fn from_text(text: &str) -> Result<PublicKey, Error> {
        if text.lines().next() != Some("carbon public key") {
            return Err(Error::BadKey("not a public key file".to_string()));
        }
        PublicKey::new(field(text, "n")?, field(text, "e")?)
    }
}

impl SecretKey {
    /// A new key: two random primes, half of the length each.
    pub fn generate(
        bits: usize,
        random: &mut Random,
    ) -> Result<SecretKey, Error> {
        if bits < 32 || !bits.is_multiple_of(2) {
            let why = "its length must be even, and at least 32";
            return Err(Error::BadKey(why.to_string()));
        }
        loop {
            let p = random_prime(bits / 2, random)?;
            let q = random_prime(bits / 2, random)?;
            if let Ok(key) = SecretKey::from_primes(&p, &q, E) {
                return Ok(key);
            }
        }
    }

    /// The key of two known primes.
    pub fn from_primes(p: &Big, q: &Big, e: u64) -> Result<SecretKey, Error> {
        if p == q {
            return Err(Error::BadKey("its primes are equal".to_string()));
        }
        let public = PublicKey::new(p.mul(q), Big::from_u64(e))?;
        let round = p.sub(&Big::one()).mul(&q.sub(&Big::one()));
        let d = public.e.inverse_on(&round).ok_or_else(|| {
            Error::BadKey("its exponent cannot be undone".to_string())
        })?;
        Ok(SecretKey { public, d })
    }

    /// The key with these published numbers, checked by signing once.
    pub fn from_numbers(n: Big, e: Big, d: Big) -> Result<SecretKey, Error> {
        let public = PublicKey::new(n, e)?;
        let key = SecretKey { public, d };
        let two = Big::from_u64(2);
        if key.public.raw_open(&key.raw_sign(&two)?)? != two {
            let why = "its two exponents do not belong together";
            return Err(Error::BadKey(why.to_string()));
        }
        Ok(key)
    }

    /// Sign a number, with nothing around it.
    pub fn raw_sign(&self, message: &Big) -> Result<Big, Error> {
        if *message >= self.public.n {
            return Err(Error::TooLarge);
        }
        Ok(message.pow_on(&self.d, &self.public.n))
    }

    pub fn to_text(&self) -> String {
        format!(
            "carbon secret key\nn {}\ne {}\nd {}\n",
            self.public.n.to_hex(),
            self.public.e.to_hex(),
            self.d.to_hex()
        )
    }

    pub fn from_text(text: &str) -> Result<SecretKey, Error> {
        if text.lines().next() != Some("carbon secret key") {
            return Err(Error::BadKey("not a secret key file".to_string()));
        }
        SecretKey::from_numbers(
            field(text, "n")?,
            field(text, "e")?,
            field(text, "d")?,
        )
    }
}

/// The number after `name` in a key file.
fn field(text: &str, name: &str) -> Result<Big, Error> {
    let line = text
        .lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(' '))
        .ok_or_else(|| Error::BadKey(format!("it has no {name}")))?;
    Big::from_hex(line)
}
