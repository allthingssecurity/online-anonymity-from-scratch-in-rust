//! Privacy Pass, token type 2: which bytes go where.
//! The rules are in RFC 9577 (challenge, token) and RFC 9578 (issuing).

use crate::big::Big;
use crate::blind::{self, Blinded, Variant};
use crate::error::Error;
use crate::random::Random;
use crate::rsa::{E, PublicKey, SecretKey};
use crate::sha256::sha256;

/// Token type 2: blind RSA with a key of 2048 bits.
pub const TYPE: [u8; 2] = [0, 2];
/// Its padding: a salt of 48 bytes, and no random bytes in front.
const VARIANT: Variant = Variant::PSS_DETERMINISTIC;
/// Bytes in the clock number, and so in a signature.
const SIGNATURE: usize = 256;
/// Bytes that are signed: type, nonce, challenge hash and key id.
const SLIP: usize = 2 + 32 + 32 + 32;

/// How every key of this type begins. It says: a key for RSA with PSS,
/// SHA-384 and a salt of 48 bytes, and now comes a number of 2048 bits.
const KEY_START: [u8; 81] = [
    0x30, 0x82, 0x01, 0x52, 0x30, 0x3d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86,
    0xf7, 0x0d, 0x01, 0x01, 0x0a, 0x30, 0x30, 0xa0, 0x0d, 0x30, 0x0b, 0x06,
    0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0xa1, 0x1a,
    0x30, 0x18, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01,
    0x08, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
    0x02, 0x02, 0xa2, 0x03, 0x02, 0x01, 0x30, 0x03, 0x82, 0x01, 0x0f, 0x00,
    0x30, 0x82, 0x01, 0x0a, 0x02, 0x82, 0x01, 0x01, 0x00,
];
/// How every key ends: a number of three bytes, 65537.
const KEY_END: [u8; 5] = [0x02, 0x03, 0x01, 0x00, 0x01];

/// The key as the standard writes it: 342 bytes.
pub fn encode_key(key: &PublicKey) -> Result<Vec<u8>, Error> {
    if key.n.bits() != 2048 || key.e != Big::from_u64(E) {
        let why = "tokens need 2048 bits and the exponent 65537";
        return Err(Error::BadKey(why.to_string()));
    }
    let n = key.n.to_bytes(SIGNATURE)?;
    Ok([&KEY_START[..], &n, &KEY_END].concat())
}

/// The key inside those 342 bytes.
pub fn decode_key(bytes: &[u8]) -> Result<PublicKey, Error> {
    let n = bytes
        .strip_prefix(&KEY_START)
        .and_then(|rest| rest.strip_suffix(&KEY_END))
        .ok_or_else(|| Error::BadKey("not a key for tokens".to_string()))?;
    let key = PublicKey::new(Big::from_bytes(n), Big::from_u64(E))?;
    encode_key(&key)?; // refuses any other length
    Ok(key)
}

/// The short name of a key: the hash of its 342 bytes.
pub fn key_id(key: &PublicKey) -> Result<[u8; 32], Error> {
    Ok(sha256(&encode_key(key)?))
}

/// What the site sends: which tokens it takes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Challenge {
    /// Whose signature the site trusts.
    pub issuer: String,
    /// Empty, or 32 bytes that tie the token to this one visit.
    pub context: Vec<u8>,
    /// Where the token can be spent.
    pub sites: Vec<String>,
}

impl Challenge {
    pub fn to_bytes(&self) -> Vec<u8> {
        let sites = self.sites.join(",");
        let two = |len: usize| (len as u16).to_be_bytes();
        let mut bytes = TYPE.to_vec();
        bytes.extend_from_slice(&two(self.issuer.len()));
        bytes.extend_from_slice(self.issuer.as_bytes());
        bytes.push(self.context.len() as u8);
        bytes.extend_from_slice(&self.context);
        bytes.extend_from_slice(&two(sites.len()));
        bytes.extend_from_slice(sites.as_bytes());
        bytes
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Challenge, Error> {
        let mut rest = bytes;
        if take(&mut rest, 2)? != TYPE {
            return Err(Error::Token("a token of another type"));
        }
        let issuer = take_text(&mut rest)?;
        let len = take(&mut rest, 1)?[0] as usize;
        let context = take(&mut rest, len)?.to_vec();
        let sites = take_text(&mut rest)?;
        if issuer.is_empty() || !matches!(len, 0 | 32) || !rest.is_empty() {
            return Err(MALFORMED);
        }
        let sites = sites.split(',').filter(|site| !site.is_empty());
        Ok(Challenge {
            issuer,
            context,
            sites: sites.map(str::to_string).collect(),
        })
    }
}

const MALFORMED: Error = Error::Token("the bytes are in the wrong shape");

/// Cut `len` bytes off the front.
fn take<'a>(rest: &mut &'a [u8], len: usize) -> Result<&'a [u8], Error> {
    let (front, back) = rest.split_at_checked(len).ok_or(MALFORMED)?;
    *rest = back;
    Ok(front)
}

/// Two bytes with a length, then that many bytes of text.
fn take_text(rest: &mut &[u8]) -> Result<String, Error> {
    let len = take(rest, 2)?;
    let len = u16::from_be_bytes([len[0], len[1]]) as usize;
    let text = take(rest, len)?;
    if !text.is_ascii() {
        return Err(MALFORMED);
    }
    String::from_utf8(text.to_vec()).map_err(|_| MALFORMED)
}

/// A token on its way: the slip, and the envelope around it.
pub struct Waiting {
    /// Goes to the issuer: type, one byte of the key id, the envelope.
    pub request: Vec<u8>,
    /// Stays with the visitor.
    slip: Vec<u8>,
    undo: Big,
}

/// The visitor's first step: write a slip and close the envelope.
pub fn request(
    key: &PublicKey,
    challenge: &[u8],
    random: &mut Random,
) -> Result<Waiting, Error> {
    let slip = slip(key, challenge, &random.bytes(32)?)?;
    let blinded = blind::blind(key, VARIANT, &slip, random)?;
    waiting(key, slip, blinded)
}

/// The same with the random numbers already chosen. Only for checking
/// published examples.
pub fn request_with(
    key: &PublicKey,
    challenge: &[u8],
    nonce: &[u8],
    salt: &[u8],
    secret: &Big,
) -> Result<Waiting, Error> {
    let slip = slip(key, challenge, nonce)?;
    let blinded = blind::blind_with(key, &slip, salt, secret)?;
    waiting(key, slip, blinded)
}

/// The 98 bytes that get signed.
fn slip(
    key: &PublicKey,
    challenge: &[u8],
    nonce: &[u8],
) -> Result<Vec<u8>, Error> {
    Ok([&TYPE[..], nonce, &sha256(challenge), &key_id(key)?].concat())
}

fn waiting(
    key: &PublicKey,
    slip: Vec<u8>,
    blinded: Blinded,
) -> Result<Waiting, Error> {
    let last = key_id(key)?[31];
    let request = [&TYPE[..], &[last], &blinded.message].concat();
    Ok(Waiting {
        request,
        slip,
        undo: blinded.undo,
    })
}

/// The issuer's step: sign the envelope.
pub fn sign(key: &SecretKey, request: &[u8]) -> Result<Vec<u8>, Error> {
    let mut envelope = request;
    if take(&mut envelope, 2)? != TYPE {
        return Err(Error::Token("a token of another type"));
    }
    if take(&mut envelope, 1)?[0] != key_id(&key.public)?[31] {
        return Err(Error::Token("made for another key"));
    }
    blind::blind_sign(key, envelope)
}

/// The visitor's last step: open the envelope. The token is the slip
/// with the signature behind it, 354 bytes.
pub fn finish(
    key: &PublicKey,
    waiting: &Waiting,
    answer: &[u8],
) -> Result<Vec<u8>, Error> {
    let Waiting { slip, undo, .. } = waiting;
    let signature = blind::finalize(key, VARIANT, slip, answer, undo)?;
    Ok([&slip[..], &signature].concat())
}

/// The site's step: is this a token for this challenge, signed with this
/// key? Gives back the nonce, so that the site can cross it off.
pub fn check(
    key: &PublicKey,
    challenge: &[u8],
    token: &[u8],
) -> Result<[u8; 32], Error> {
    if token.len() != SLIP + SIGNATURE {
        return Err(MALFORMED);
    }
    let (slip, signature) = token.split_at(SLIP);
    if slip[..2] != TYPE {
        return Err(Error::Token("a token of another type"));
    }
    if slip[34..66] != sha256(challenge) {
        return Err(Error::Token("made for another challenge"));
    }
    if slip[66..] != key_id(key)? {
        return Err(Error::Token("made for another key"));
    }
    blind::verify(key, VARIANT, slip, signature)?;
    let mut nonce = [0; 32];
    nonce.copy_from_slice(&slip[2..34]);
    Ok(nonce)
}
