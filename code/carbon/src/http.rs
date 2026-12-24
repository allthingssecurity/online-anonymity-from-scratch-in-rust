//! A very small piece of HTTP/1.1: one question and one answer for each
//! connection, and bodies of a known length only.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::thread;
use std::time::Duration;

use crate::error::Error;

/// More than any message in this book needs.
const LONGEST_LINE: u64 = 4096;
const MOST_HEADERS: usize = 32;
const LONGEST_BODY: usize = 4096;
/// Nobody may keep a server waiting for longer than this.
const PATIENCE: Duration = Duration::from_secs(10);

/// A question or an answer. Both have the same shape.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    /// "GET /tickets HTTP/1.1", or "HTTP/1.1 200 OK".
    pub first: String,
    /// Names and values: ("Content-Type", "text/plain").
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Message {
    pub fn request(method: &str, path: &str) -> Message {
        Message::new(format!("{method} {path} HTTP/1.1"))
    }

    pub fn answer(status: u16) -> Message {
        let reason = match status {
            200 => "OK",
            400 => "Bad Request",
            401 => "Unauthorized",
            403 => "Forbidden",
            404 => "Not Found",
            422 => "Unprocessable Content",
            _ => "Internal Server Error",
        };
        Message::new(format!("HTTP/1.1 {status} {reason}"))
    }

    fn new(first: String) -> Message {
        Message {
            first,
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    pub fn with(mut self, name: &str, value: &str) -> Message {
        self.headers.push((name.to_string(), value.to_string()));
        self
    }

    pub fn body(mut self, body: &[u8]) -> Message {
        self.body = body.to_vec();
        self
    }

    /// The value of a header. Capitals in its name do not matter.
    pub fn header(&self, name: &str) -> Option<&str> {
        let mut all = self.headers.iter();
        all.find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    /// The number in the first line of an answer, or 0 in a question.
    pub fn status(&self) -> u16 {
        let mut words = self.first.split(' ').skip(1);
        words.next().and_then(|w| w.parse().ok()).unwrap_or(0)
    }

    /// Method and path of a question: "GET /tickets".
    pub fn wants(&self) -> &str {
        self.first.strip_suffix(" HTTP/1.1").unwrap_or("")
    }

    fn write(&self, to: &mut impl Write) -> Result<(), Error> {
        let mut text = format!("{}\r\n", self.first);
        for (name, value) in &self.headers {
            text += &format!("{name}: {value}\r\n");
        }
        text += &format!("Content-Length: {}\r\n", self.body.len());
        text += "Connection: close\r\n\r\n";
        let mut bytes = text.into_bytes();
        bytes.extend_from_slice(&self.body);
        to.write_all(&bytes).map_err(broken)
    }

    pub fn read(from: impl Read) -> Result<Message, Error> {
        let mut from = BufReader::new(from);
        let mut message = Message::new(read_line(&mut from)?);
        loop {
            let line = read_line(&mut from)?;
            if line.is_empty() {
                break; // an empty line ends the headers
            }
            let (name, value) =
                line.split_once(':').ok_or_else(|| bad("a header"))?;
            if message.headers.len() == MOST_HEADERS {
                return Err(bad("the number of headers"));
            }
            message = message.with(name, value.trim());
        }
        if message.header("Transfer-Encoding").is_some() {
            return Err(bad("a body in pieces"));
        }
        let len = message.header("Content-Length").unwrap_or("0");
        let len: usize = len.parse().map_err(|_| bad("the length"))?;
        if len > LONGEST_BODY {
            return Err(bad("the length"));
        }
        message.body = vec![0; len];
        from.read_exact(&mut message.body).map_err(broken)?;
        Ok(message)
    }
}

/// One line without its end, which is a return and a line feed.
fn read_line(from: &mut impl BufRead) -> Result<String, Error> {
    let mut line = Vec::new();
    from.take(LONGEST_LINE)
        .read_until(b'\n', &mut line)
        .map_err(broken)?;
    let line = line.strip_suffix(b"\r\n").ok_or_else(|| bad("a line"))?;
    String::from_utf8(line.to_vec()).map_err(|_| bad("a line"))
}

/// Send one question and wait for the answer.
pub fn ask(server: SocketAddr, question: &Message) -> Result<Message, Error> {
    let mut stream = TcpStream::connect(server).map_err(broken)?;
    stream.set_read_timeout(Some(PATIENCE)).map_err(broken)?;
    question.write(&mut stream)?;
    Message::read(stream)
}

/// Listen on this machine only. Port 0 means: any free one.
pub fn listen(port: u16) -> Result<(TcpListener, SocketAddr), Error> {
    let listener = TcpListener::bind(("127.0.0.1", port)).map_err(broken)?;
    let address = listener.local_addr().map_err(broken)?;
    Ok((listener, address))
}

/// Answer one visitor after another, for as long as the program runs.
pub fn serve(
    listener: TcpListener,
    mut answer: impl FnMut(&Message) -> Message + Send + 'static,
) {
    thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            // A visitor who hangs up is no reason to stop.
            let _ = serve_one(&mut stream, &mut answer);
        }
    });
}

fn serve_one(
    stream: &mut TcpStream,
    answer: &mut impl FnMut(&Message) -> Message,
) -> Result<(), Error> {
    stream.set_read_timeout(Some(PATIENCE)).map_err(broken)?;
    let reply = match Message::read(&mut *stream) {
        Ok(question) => answer(&question),
        Err(_) => Message::answer(400),
    };
    reply.write(stream)
}

fn bad(what: &str) -> Error {
    Error::Http(format!("cannot read {what}"))
}

fn broken(why: std::io::Error) -> Error {
    Error::Http(why.to_string())
}
