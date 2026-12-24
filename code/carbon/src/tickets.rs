//! The ticket sale: the issuer, the ticket site and a visitor, talking
//! HTTP on this machine.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::base64url;
use crate::error::Error;
use crate::hex::{short, to_hex};
use crate::http::{self, Message};
use crate::pass::{self, Challenge};
use crate::random::Random;
use crate::rsa::{PublicKey, SecretKey};

pub const ISSUER: &str = "issuer.fair.example";
pub const SITE: &str = "tickets.fair.example";
/// Tokens for each code that Ruth hands out.
pub const TOKENS_PER_CODE: u32 = 2;

const ASK: &str = "application/private-token-request";
const REPLY: &str = "application/private-token-response";

/// What one side writes down. The side itself runs in a thread of its
/// own, and we want to look into its notebook from outside.
#[derive(Clone, Default)]
pub struct Notebook(Arc<Mutex<Vec<String>>>);

impl Notebook {
    fn write(&self, line: String) {
        self.lines().push(line);
    }

    pub fn read(&self) -> Vec<String> {
        self.lines().clone()
    }

    fn lines(&self) -> MutexGuard<'_, Vec<String>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Signs tokens for people with a code from Ruth's desk.
pub struct Issuer {
    key: SecretKey,
    /// How many tokens each code can still get.
    codes: HashMap<String, u32>,
    pub notes: Notebook,
}

impl Issuer {
    pub fn new(key: SecretKey) -> Issuer {
        Issuer {
            key,
            codes: HashMap::new(),
            notes: Notebook::default(),
        }
    }

    /// Ruth has seen a person at her desk, and hands over a new code.
    pub fn new_code(&mut self, random: &mut Random) -> Result<String, Error> {
        let code = to_hex(&random.bytes(8)?);
        self.codes.insert(code.clone(), TOKENS_PER_CODE);
        Ok(code)
    }

    pub fn answer(&mut self, question: &Message) -> Message {
        if question.wants() != "POST /token-request" {
            return Message::answer(404);
        }
        if question.header("Content-Type") != Some(ASK) {
            return refuse(422, "not a token request");
        }
        let code = question.header("Desk-Code").unwrap_or("");
        let Some(left) = self.codes.get_mut(code) else {
            return refuse(403, "nobody vouches for this visitor");
        };
        if *left == 0 {
            return refuse(403, "this code has no tokens left");
        }
        match pass::sign(&self.key, &question.body) {
            Ok(signed) => {
                *left -= 1;
                let envelope = short(&to_hex(&question.body[3..]));
                self.notes
                    .write(format!("code {code}, envelope {envelope}"));
                Message::answer(200)
                    .with("Content-Type", REPLY)
                    .body(&signed)
            }
            Err(problem) => refuse(422, &problem.to_string()),
        }
    }
}

/// Sells a ticket for each good token.
pub struct Site {
    key: PublicKey,
    challenge: Vec<u8>,
    used: HashSet<[u8; 32]>,
    pub notes: Notebook,
}

impl Site {
    pub fn new(name: &str, key: PublicKey) -> Site {
        let challenge = Challenge {
            issuer: ISSUER.to_string(),
            context: Vec::new(),
            sites: vec![name.to_string()],
        };
        Site {
            key,
            challenge: challenge.to_bytes(),
            used: HashSet::new(),
            notes: Notebook::default(),
        }
    }

    pub fn answer(&mut self, question: &Message) -> Message {
        if question.wants() != "GET /tickets" {
            return Message::answer(404);
        }
        let taken = match question.header("Authorization") {
            None => Err(Error::Token("a token, please")),
            Some(value) => self.take(value),
        };
        match taken {
            Ok(()) => Message::answer(200)
                .with("Content-Type", "text/plain")
                .body(b"one ticket for Saturday\n"),
            Err(problem) => self.ask_for_token(&problem.to_string()),
        }
    }

    /// Check a token, and cross it off.
    fn take(&mut self, value: &str) -> Result<(), Error> {
        let token = base64url::decode(field(value, "token")?)?;
        let nonce = pass::check(&self.key, &self.challenge, &token)?;
        if !self.used.insert(nonce) {
            return Err(Error::Token("this token was used before"));
        }
        let signature = short(&to_hex(&token[98..]));
        let nonce = short(&to_hex(&nonce));
        self.notes
            .write(format!("nonce {nonce}, signature {signature}"));
        Ok(())
    }

    fn ask_for_token(&self, why: &str) -> Message {
        let Ok(key) = pass::encode_key(&self.key) else {
            return Message::answer(500);
        };
        let value = format!(
            "PrivateToken challenge=\"{}\", token-key=\"{}\"",
            base64url::encode(&self.challenge),
            base64url::encode(&key)
        );
        refuse(401, why).with("WWW-Authenticate", &value)
    }
}

/// A visitor's program, which fetches tokens and spends them.
pub struct Visitor {
    /// The issuer's key, from the poster in Ruth's window.
    pub key: PublicKey,
    pub issuer: SocketAddr,
    pub code: String,
}

impl Visitor {
    /// Ask a site for its challenge, and decide whether to go along.
    pub fn challenge(
        &self,
        site: SocketAddr,
        name: &str,
    ) -> Result<Vec<u8>, Error> {
        let answer = http::ask(site, &tickets(name))?;
        let value = answer
            .header("WWW-Authenticate")
            .ok_or(Error::Token("the site asks for no token"))?;
        let bytes = base64url::decode(field(value, "challenge")?)?;
        let challenge = Challenge::from_bytes(&bytes)?;
        let sites = &challenge.sites;
        if !sites.is_empty() && !sites.iter().any(|site| site == name) {
            return Err(Error::Token("a challenge for another site"));
        }
        let key = base64url::decode(field(value, "token-key")?)?;
        if pass::decode_key(&key)? != self.key {
            return Err(Error::Token("not the key on the poster"));
        }
        Ok(bytes)
    }

    /// Get one token from the issuer.
    pub fn fetch(
        &self,
        challenge: &[u8],
        random: &mut Random,
    ) -> Result<Vec<u8>, Error> {
        let waiting = pass::request(&self.key, challenge, random)?;
        let question = Message::request("POST", "/token-request")
            .with("Host", ISSUER)
            .with("Content-Type", ASK)
            .with("Accept", REPLY)
            .with("Desk-Code", &self.code)
            .body(&waiting.request);
        let answer = http::ask(self.issuer, &question)?;
        if answer.status() != 200 {
            return Err(Error::Http(outcome(&answer)));
        }
        pass::finish(&self.key, &waiting, &answer.body)
    }
}

/// Hand a token to a site.
pub fn spend(
    site: SocketAddr,
    name: &str,
    token: &[u8],
) -> Result<Message, Error> {
    let token = base64url::encode(token);
    let value = format!("PrivateToken token=\"{token}\"");
    http::ask(site, &tickets(name).with("Authorization", &value))
}

fn tickets(name: &str) -> Message {
    Message::request("GET", "/tickets").with("Host", name)
}

/// The text between the quotation marks after `name=`.
fn field<'a>(value: &'a str, name: &str) -> Result<&'a str, Error> {
    let missing = Error::Token("the header has a part missing");
    let parts = value.strip_prefix("PrivateToken ").unwrap_or("");
    parts
        .split(',')
        .find_map(|part| {
            let rest = part.trim().strip_prefix(name)?;
            rest.strip_prefix("=\"")?.strip_suffix('"')
        })
        .ok_or(missing)
}

fn refuse(status: u16, why: &str) -> Message {
    Message::answer(status)
        .with("Content-Type", "text/plain")
        .body(format!("{why}\n").as_bytes())
}

/// "401: a token, please": the number of an answer, and its text.
pub fn outcome(answer: &Message) -> String {
    let text = String::from_utf8_lossy(&answer.body);
    format!("{}: {}", answer.status(), text.trim_end())
}

/// Start a server on a free port, and say where it is.
pub fn start(
    answer: impl FnMut(&Message) -> Message + Send + 'static,
) -> Result<SocketAddr, Error> {
    let (listener, address) = http::listen(0)?;
    http::serve(listener, answer);
    Ok(address)
}

/// One ticket bought as it should be, and then five attempts to cheat.
pub fn sale(random: &mut Random) -> Result<String, Error> {
    let mut lines = vec![random.describe()];
    let secret = SecretKey::generate(2048, random)?;
    let key = secret.public.clone();
    let mut issuer = Issuer::new(secret);
    let code = issuer.new_code(random)?;
    let mut site = Site::new(SITE, key.clone());
    let notebooks = [
        ("issuer", issuer.notes.clone()),
        ("site", site.notes.clone()),
    ];
    let issuer_at = start(move |question| issuer.answer(question))?;
    let site_at = start(move |question| site.answer(question))?;
    let mut visitor = Visitor {
        key: key.clone(),
        issuer: issuer_at,
        code,
    };
    let mut say = |who: &str, what: String| {
        lines.push(format!("{who:<9}{what}"));
    };

    say("visitor", "GET /tickets".to_string());
    let first = http::ask(site_at, &tickets(SITE))?;
    say("site", outcome(&first));
    let challenge = visitor.challenge(site_at, SITE)?;
    say("visitor", format!("POST /token-request, {}", visitor.code));
    let token = visitor.fetch(&challenge, random)?;
    say("issuer", "200: an answer of 256 bytes".to_string());
    say(
        "visitor",
        format!("GET /tickets, token of {} bytes", token.len()),
    );
    say("site", outcome(&spend(site_at, SITE, &token)?));

    lines.push("what each side wrote down".to_string());
    for (who, notes) in notebooks {
        for entry in notes.read() {
            lines.push(format!("{who:<9}{entry}"));
        }
    }

    lines.push("cheats".to_string());
    let mut cheat = |what: &str, result: String| {
        lines.push(format!("{what:<24}{result}"));
    };
    cheat(
        "the same token again",
        outcome(&spend(site_at, SITE, &token)?),
    );
    let mut changed = token.clone();
    changed[2] ^= 1; // the first byte of the nonce
    cheat("a changed nonce", outcome(&spend(site_at, SITE, &changed)?));
    let other = "raffle.fair.example";
    let mut raffle = Site::new(other, key);
    let other_at = start(move |question| raffle.answer(question))?;
    let challenge_there = visitor.challenge(other_at, other)?;
    let token = visitor.fetch(&challenge_there, random)?;
    cheat(
        "a token for the raffle",
        outcome(&spend(site_at, SITE, &token)?),
    );
    let mut refused = |what: &str, visitor: &Visitor| {
        let result = match visitor.fetch(&challenge, random) {
            Ok(_) => "a token".to_string(),
            Err(problem) => problem.to_string(),
        };
        cheat(what, result);
    };
    refused("a third token", &visitor);
    visitor.code = "0123456789abcdef".to_string();
    refused("a code from nowhere", &visitor);
    Ok(lines.join("\n"))
}

/// Only the ticket site, until the program is stopped.
pub fn open_site(port: u16, random: &mut Random) -> Result<String, Error> {
    let key = SecretKey::generate(2048, random)?;
    let mut site = Site::new(SITE, key.public);
    let (listener, address) = http::listen(port)?;
    println!("{}", random.describe());
    println!("the ticket site is at http://{address}/tickets");
    http::serve(listener, move |question| site.answer(question));
    loop {
        std::thread::park(); // the other thread does the work
    }
}
