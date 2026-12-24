//! Random bytes: the operating system's, or a dice cup that repeats itself.

use std::fs::File;
use std::io::Read;

use crate::big::Big;
use crate::error::Error;

/// Where random bytes come from.
pub enum Random {
    /// The operating system. Everything that matters uses this one.
    System(File),
    /// The same bytes on every run, for tests and for the book's output.
    Dice(Dice),
}

impl Random {
    pub fn system() -> Result<Random, Error> {
        let file = File::open("/dev/urandom")
            .map_err(|e| Error::Random(e.to_string()))?;
        Ok(Random::System(file))
    }

    pub fn seeded(seed: u64) -> Random {
        Random::Dice(Dice { seed, state: seed })
    }

    /// The line every command prints first.
    pub fn describe(&self) -> String {
        match self {
            Random::System(_) => "random: system".to_string(),
            Random::Dice(dice) => format!("random: seed {}", dice.seed),
        }
    }

    pub fn bytes(&mut self, len: usize) -> Result<Vec<u8>, Error> {
        let mut bytes = vec![0; len];
        match self {
            Random::System(file) => file
                .read_exact(&mut bytes)
                .map_err(|e| Error::Random(e.to_string()))?,
            Random::Dice(dice) => bytes.fill_with(|| dice.roll() as u8),
        }
        Ok(bytes)
    }

    /// A random number with at most `bits` binary digits.
    pub fn bits(&mut self, bits: usize) -> Result<Big, Error> {
        let mut bytes = self.bytes(bits.div_ceil(8))?;
        if let Some(first) = bytes.first_mut() {
            *first >>= (8 - bits % 8) % 8; // drop the ones too many
        }
        Ok(Big::from_bytes(&bytes))
    }

    /// A random number from 0 up to `limit` - 1, each as likely as the
    /// others: draw one of the right length, and again if it is too large.
    pub fn below(&mut self, limit: &Big) -> Result<Big, Error> {
        assert!(!limit.is_zero(), "nothing is below zero");
        loop {
            let n = self.bits(limit.bits())?;
            if n < *limit {
                return Ok(n);
            }
        }
    }
}

/// A generator that anybody who knows the seed can repeat (SplitMix64).
pub struct Dice {
    seed: u64,
    state: u64,
}

impl Dice {
    fn roll(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e3779b97f4a7c15);
        let z = self.state;
        let z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        let z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        z ^ (z >> 31)
    }
}
