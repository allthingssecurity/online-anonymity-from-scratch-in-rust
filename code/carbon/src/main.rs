//! The command line of carbon.

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    match run(&words) {
        Ok(text) => {
            println!("{text}");
            ExitCode::SUCCESS
        }
        Err(problem) => {
            eprintln!("carbon: {problem}");
            ExitCode::FAILURE
        }
    }
}

fn run(words: &[&str]) -> Result<String, String> {
    match words {
        [] => Ok(format!("carbon {}", env!("CARGO_PKG_VERSION"))),
        ["pencil"] => carbon::pencil::story(5, 2),
        ["pencil", slip, secret] => {
            carbon::pencil::story(number(slip)?, number(secret)?)
        }
        _ => Err("use: carbon pencil [SLIP SECRET]".to_string()),
    }
}

fn number(word: &str) -> Result<u64, String> {
    word.parse().map_err(|_| format!("not a number: {word}"))
}
