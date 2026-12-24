//! Chapter 7: base64url, HTTP, the bytes of a token, and the sale.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};

use carbon::base64url;
use carbon::big::Big;
use carbon::cli;
use carbon::error::Error;
use carbon::hex::from_hex;
use carbon::http::{self, Message};
use carbon::pass::{self, Challenge};
use carbon::random::Random;
use carbon::rsa::SecretKey;
use carbon::tickets::{ISSUER, Issuer, SITE, Site, Visitor, spend, start};

fn value<'a>(block: &'a str, name: &str) -> &'a str {
    block
        .lines()
        .find_map(|l| l.strip_prefix(name)?.strip_prefix(" ="))
        .unwrap_or_else(|| panic!("no {name}"))
        .trim()
}

fn blocks() -> Vec<&'static str> {
    let file = include_str!("data/rfc9578-type2.txt");
    file.split("\n# test vector ").skip(1).collect()
}

fn challenge(site: &str) -> Challenge {
    Challenge {
        issuer: ISSUER.to_string(),
        context: Vec::new(),
        sites: vec![site.to_string()],
    }
}

#[test]
fn base64url_as_published() {
    // RFC 4648, section 10
    let cases = [
        ("", ""),
        ("f", "Zg=="),
        ("fo", "Zm8="),
        ("foo", "Zm9v"),
        ("foob", "Zm9vYg=="),
        ("fooba", "Zm9vYmE="),
        ("foobar", "Zm9vYmFy"),
    ];
    for (plain, text) in cases {
        assert_eq!(base64url::encode(plain.as_bytes()), text);
        assert_eq!(base64url::decode(text).unwrap(), plain.as_bytes());
    }
    assert_eq!(base64url::encode(&[0xfb, 0xff]), "-_8=");
}

#[test]
fn base64url_has_one_form_only() {
    for text in [
        "Zg", "Zg=", "Zh==", "Zm9=", "Z===", "====", "Zg==Zg==", "Zm+v",
        "Zm/v", "Zm 9", "Zm9v\n", "é==",
    ] {
        assert!(base64url::decode(text).is_err(), "{text}");
    }
    let mut random = Random::seeded(1);
    for len in 0..100 {
        let bytes = random.bytes(len).unwrap();
        let text = base64url::encode(&bytes);
        assert_eq!(base64url::decode(&text).unwrap(), bytes);
    }
}

#[test]
fn the_five_published_examples() {
    assert_eq!(blocks().len(), 5);
    // The five share one key, which stands with the first.
    let number = |name: &str| Big::from_hex(value(blocks()[0], name)).unwrap();
    let issuer =
        SecretKey::from_numbers(number("n"), number("e"), number("d")).unwrap();
    let key = &issuer.public;
    for block in blocks() {
        let bytes = |name: &str| from_hex(value(block, name)).unwrap();
        assert_eq!(pass::encode_key(key).unwrap(), bytes("pkI"));
        assert_eq!(pass::decode_key(&bytes("pkI")).unwrap(), *key);

        let sent = bytes("token_challenge");
        let read = Challenge::from_bytes(&sent).unwrap();
        assert_eq!(read.issuer, "issuer.example");
        assert_eq!(read.to_bytes(), sent);

        let waiting = pass::request_with(
            key,
            &sent,
            &bytes("nonce"),
            &bytes("salt"),
            &Big::from_bytes(&bytes("blind")),
        )
        .unwrap();
        assert_eq!(waiting.request, bytes("token_request"));
        assert_eq!(waiting.request.len(), 259);
        let response = pass::sign(&issuer, &waiting.request).unwrap();
        assert_eq!(response, bytes("token_response"));
        assert_eq!(response.len(), 256);
        let token = pass::finish(key, &waiting, &response).unwrap();
        assert_eq!(token, bytes("token"));
        assert_eq!(token.len(), 354);
        let nonce = pass::check(key, &sent, &token).unwrap();
        assert_eq!(nonce[..], bytes("nonce"));
    }
}

#[test]
fn challenges_in_the_wrong_shape() {
    let good = challenge("a.example,b.example").to_bytes();
    let read = Challenge::from_bytes(&good).unwrap();
    assert_eq!(read.sites, ["a.example", "b.example"]);
    for len in 0..good.len() {
        assert!(Challenge::from_bytes(&good[..len]).is_err());
    }
    let longer = [&good[..], b"x"].concat();
    assert!(Challenge::from_bytes(&longer).is_err());
    let mut other_type = good.clone();
    other_type[1] = 1;
    assert_eq!(
        Challenge::from_bytes(&other_type),
        Err(Error::Token("a token of another type"))
    );
    let mut short_context = challenge("a.example");
    short_context.context = vec![0; 31];
    assert!(Challenge::from_bytes(&short_context.to_bytes()).is_err());
    let mut no_issuer = challenge("a.example");
    no_issuer.issuer.clear();
    assert!(Challenge::from_bytes(&no_issuer.to_bytes()).is_err());
}

#[test]
fn a_token_with_any_part_changed() {
    let mut random = Random::seeded(2);
    let issuer = SecretKey::generate(2048, &mut random).unwrap();
    let other = SecretKey::generate(2048, &mut random).unwrap();
    let key = &issuer.public;
    let here = challenge(SITE).to_bytes();
    let waiting = pass::request(key, &here, &mut random).unwrap();
    let answer = pass::sign(&issuer, &waiting.request).unwrap();
    let token = pass::finish(key, &waiting, &answer).unwrap();
    assert!(pass::check(key, &here, &token).is_ok());
    for i in 0..token.len() {
        let mut changed = token.clone();
        changed[i] ^= 1;
        assert!(pass::check(key, &here, &changed).is_err(), "byte {i}");
    }
    assert!(pass::check(key, &here, &token[1..]).is_err());
    let there = challenge("raffle.fair.example").to_bytes();
    assert_eq!(
        pass::check(key, &there, &token),
        Err(Error::Token("made for another challenge"))
    );
    assert_eq!(
        pass::check(&other.public, &here, &token),
        Err(Error::Token("made for another key"))
    );
    // the wrong issuer, a wrong answer, and requests in the wrong shape
    assert!(pass::sign(&other, &waiting.request).is_err());
    let mut wrong = answer.clone();
    wrong[9] ^= 1;
    assert!(pass::finish(key, &waiting, &wrong).is_err());
    for len in 0..waiting.request.len() {
        assert!(pass::sign(&issuer, &waiting.request[..len]).is_err());
    }
    // a key of another length is not a key for tokens
    let small = SecretKey::generate(1024, &mut random).unwrap();
    assert!(pass::encode_key(&small.public).is_err());
    assert!(pass::decode_key(&[0; 342]).is_err());
}

/// Send bytes as they are, and give back all that comes.
fn raw(to: SocketAddr, bytes: &[u8]) -> String {
    let mut stream = TcpStream::connect(to).unwrap();
    stream.write_all(bytes).unwrap();
    stream.shutdown(std::net::Shutdown::Write).unwrap();
    let mut text = String::new();
    let _ = stream.read_to_string(&mut text);
    text
}

#[test]
fn http_on_the_wire() {
    let at = start(|question| {
        let text = format!("{} {}", question.wants(), question.body.len());
        Message::answer(200).with("X-A", "b").body(text.as_bytes())
    })
    .unwrap();
    assert!(at.ip().is_loopback());
    assert_eq!(
        raw(at, b"GET /x HTTP/1.1\r\nHost: a\r\n\r\n"),
        "HTTP/1.1 200 OK\r\nX-A: b\r\nContent-Length: 8\r\n\
         Connection: close\r\n\r\nGET /x 0"
    );
    let with_body = b"POST /x HTTP/1.1\r\ncontent-length:  3\r\n\r\nabc";
    assert!(raw(at, with_body).ends_with("POST /x 3"));
    let many = "A: b\r\n".repeat(33);
    let long = "a".repeat(5000);
    for bad in [
        "GET /x HTTP/1.1\r\nno colon\r\n\r\n".to_string(),
        "GET /x HTTP/1.1\nHost: a\n\n".to_string(),
        "GET /x HTTP/1.1\r\nContent-Length: 4097\r\n\r\n".to_string(),
        "GET /x HTTP/1.1\r\nContent-Length: -1\r\n\r\n".to_string(),
        "GET /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n".to_string(),
        format!("GET /x HTTP/1.1\r\n{many}\r\n"),
        format!("GET /{long} HTTP/1.1\r\n\r\n"),
    ] {
        assert!(raw(at, bad.as_bytes()).starts_with("HTTP/1.1 400 "));
    }
    // and the server is still there
    let answer = http::ask(at, &Message::request("GET", "/x")).unwrap();
    assert_eq!((answer.status(), &answer.body[..]), (200, &b"GET /x 0"[..]));
}

#[test]
fn the_visitor_refuses_a_strange_challenge() {
    let mut random = Random::seeded(3);
    let ours = SecretKey::generate(2048, &mut random).unwrap();
    let other = SecretKey::generate(2048, &mut random).unwrap();
    let mut issuer = Issuer::new(ours.clone());
    let code = issuer.new_code(&mut random).unwrap();
    let visitor = Visitor {
        key: ours.public.clone(),
        issuer: start(move |q| issuer.answer(q)).unwrap(),
        code,
    };
    let mut raffle = Site::new("raffle.fair.example", ours.public.clone());
    let at = start(move |q| raffle.answer(q)).unwrap();
    assert_eq!(
        visitor.challenge(at, SITE),
        Err(Error::Token("a challenge for another site"))
    );
    let mut wrong_key = Site::new(SITE, other.public);
    let at = start(move |q| wrong_key.answer(q)).unwrap();
    assert_eq!(
        visitor.challenge(at, SITE),
        Err(Error::Token("not the key on the poster"))
    );
}

#[test]
fn neither_notebook_knows_the_other() {
    let mut random = Random::seeded(4);
    let secret = SecretKey::generate(2048, &mut random).unwrap();
    let key = secret.public.clone();
    let mut issuer = Issuer::new(secret);
    let code = issuer.new_code(&mut random).unwrap();
    let mut site = Site::new(SITE, key.clone());
    let notes = [issuer.notes.clone(), site.notes.clone()];
    let issuer = start(move |q| issuer.answer(q)).unwrap();
    let at = start(move |q| site.answer(q)).unwrap();
    let visitor = Visitor { key, issuer, code };
    let challenge = visitor.challenge(at, SITE).unwrap();
    let token = visitor.fetch(&challenge, &mut random).unwrap();
    assert_eq!(spend(at, SITE, &token).unwrap().status(), 200);
    assert_eq!(spend(at, SITE, &token).unwrap().status(), 401);
    let [issued, spent] = notes.map(|notebook| notebook.read());
    assert_eq!((issued.len(), spent.len()), (1, 1));
    let words = |line: &str| -> Vec<String> {
        line.split([' ', ',']).map(str::to_string).collect()
    };
    let seen = words(&issued[0]);
    assert!(
        words(&spent[0])
            .iter()
            .all(|w| w.is_empty() || !seen.contains(w))
    );
}

#[test]
fn the_sale() {
    let run = |words: &[&str]| {
        let words: Vec<String> = words.iter().map(|w| w.to_string()).collect();
        cli::run(&words).unwrap()
    };
    let text = run(&["tickets", "--seed", "1"]);
    for line in [
        "site     200: one ticket for Saturday",
        "the same token again    401: this token was used before",
        "a changed nonce         401: the signature is not good",
        "a token for the raffle  401: made for another challenge",
        "a third token           403: this code has no tokens left",
        "a code from nowhere     403: nobody vouches for this visitor",
    ] {
        assert!(text.lines().any(|l| l == line), "{line}");
    }
}
