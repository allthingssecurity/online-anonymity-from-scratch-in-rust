//! Messages: one line of text there, one line back, over TCP.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::Duration;

use crate::error::Error;
use crate::hex::short;

/// The longest line that anybody reads.
const LONGEST: u64 = 100_000;
/// How long the other side may stay silent.
const PATIENCE: Duration = Duration::from_secs(10);

/// Everything that was said, for looking at afterwards.
pub type Tape = Arc<Mutex<Vec<String>>>;

/// Open a counter on a free port of this machine. It answers one line at
/// a time, in a thread of its own, until the program ends.
pub fn serve(
    mut answer: impl FnMut(&str) -> Result<String, Error> + Send + 'static,
) -> Result<SocketAddr, Error> {
    let listener = TcpListener::bind("127.0.0.1:0").map_err(network)?;
    let address = listener.local_addr().map_err(network)?;
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            // Somebody who hangs up early must not close the counter.
            let _ = reply(stream, &mut answer);
        }
    });
    Ok(address)
}

fn reply(
    mut stream: TcpStream,
    answer: &mut impl FnMut(&str) -> Result<String, Error>,
) -> io::Result<()> {
    let line = read_line(&stream)?;
    match answer(&line) {
        Ok(text) => writeln!(stream, "ok {text}"),
        Err(problem) => writeln!(stream, "no {problem}"),
    }
}

fn read_line(stream: &TcpStream) -> io::Result<String> {
    stream.set_read_timeout(Some(PATIENCE))?;
    let mut line = String::new();
    BufReader::new(stream.take(LONGEST)).read_line(&mut line)?;
    if !line.ends_with('\n') {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(line.trim_end().to_string())
}

/// A way to ask somebody questions.
#[derive(Clone)]
pub struct Phone {
    pub from: String,
    pub to: String,
    pub address: SocketAddr,
    pub tape: Tape,
}

impl Phone {
    /// Say one line and wait for the answer.
    pub fn ask(&self, line: &str) -> Result<String, Error> {
        note(&self.tape, &self.from, &self.to, line);
        let answer = self.exchange(line).map_err(network)?;
        note(&self.tape, &self.to, &self.from, &answer);
        match answer.split_once(' ').unwrap_or((&answer, "")) {
            ("ok", text) => Ok(text.to_string()),
            ("no", why) => Err(Error::Refused(why.to_string())),
            _ => Err(Error::NotUnderstood),
        }
    }

    fn exchange(&self, line: &str) -> io::Result<String> {
        let mut stream = TcpStream::connect(self.address)?;
        writeln!(stream, "{line}")?;
        read_line(&stream)
    }
}

/// Write a message on the tape, with its long numbers shortened.
fn note(tape: &Tape, from: &str, to: &str, line: &str) {
    let cut = |word: &str| {
        let parts: Vec<String> = word.split(':').map(short).collect();
        parts.join(":")
    };
    let words: Vec<String> = line.split(' ').map(cut).collect();
    let text = words.join(" ").replace(" / ", " /\n    ");
    lock(tape).push(format!("{from} to {to}\n    {text}"));
}

/// Take a shared thing for oneself until the guard is dropped.
pub fn lock<T>(shared: &Mutex<T>) -> MutexGuard<'_, T> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

fn network(problem: io::Error) -> Error {
    Error::Network(problem.to_string())
}
