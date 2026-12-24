# Online Anonymity from Scratch in Rust: the code

This is the code for the book **Online Anonymity from Scratch in Rust: Private payments, secret ballots and logins that
don't track you, built with blind signatures**, by Shashank Mohan Jain.

The program is called **carbon**, after the carbon paper in David Chaum's picture of a blind signature: a bank signs a
closed envelope, and the signature goes through onto the slip inside. Later the bank knows its own signature again. It
can't tell which envelope the slip was in.

`carbon` uses that one idea for coins, tickets without bots, an over-18 check, a vote for the best band and free rides,
all for a small town's summer fair. It uses Rust's standard library and nothing else.

**This code is for learning. It is not safe for money, votes or anybody's secrets.** Its sums take a different time for
different secrets, and nobody has audited it. A blind signature hides which slip it was, and nothing else. It does not
hide a network address, an amount or a time. The last chapter counts how much those give away.

## Try it

You need Rust and git. On a Mac or on Linux:

```
git clone https://github.com/allthingssecurity/online-anonymity-from-scratch-in-rust.git
cd online-anonymity-from-scratch-in-rust/code
cargo run -q -- envelope --seed 3 "slip 5"
```

This closes a slip in an envelope, has it signed, opens it and checks the signature. `--seed` makes the random numbers
the same every time, so that your screen shows what the book shows. Leave it out, and they come from your system.

Three more to try:

```
cargo run -q -- buy --seed 4
cargo run -q -- tickets --seed 7
cargo run -q -- crowd --seed 9
```

The first buys a lemonade over the network, with change. The second fetches a ticket with a Privacy Pass token. The
third plays a fair of 1,000 visitors and tries to name each of them.

## One tag for each chapter

`git checkout ch05` gives the code as it stands at the end of chapter 5.

| Tag | Chapter | What the program can do afterwards |
|---|---|---|
| `ch01` | The envelope | the pencil sums, on a clock of 33 hours |
| `ch02` | A signature that anyone can check | large numbers, primes, RSA keys of 2048 bits |
| `ch03` | Blinding it properly | blind signatures after RFC 9474 |
| `ch04` | Coins for the fair | a bank, a wallet and stalls that talk over TCP |
| `ch05` | The same coin twice | coins that name their buyer if they are spent twice |
| `ch06` | Smaller coins | coins on a curve, and a proof that the bank used the same key |
| `ch07` | Are you human? | Privacy Pass tokens of type 2, over HTTP |
| `ch08` | Beer tent, ballot, free rides | one key for each statement, and a ballot box that anybody can count |
| `ch09` | What still gives you away | a made-up fair, and somebody who reads the bank's lists |

## What is where

- `code/carbon`: the library and the command, with the tests of each chapter in `tests/`.
- `code/chNN-*/run.sh`: writes the outputs that the chapter prints to `results/raw/`.
- `results/raw`: those outputs.

## What it was compared with

- the ten numbers of the RSA paper of 1978, and NIST's signing examples
- the four examples in RFC 9474, and the five for token type 2 in RFC 9578
- the RSA signature forged in September 2026, for a key of 1024 bits
- published values for the hashes and for the older Cashu coin

It was built and tested on macOS on an Apple M-series Mac. The code uses only Rust's standard library, and we expect it
to work in the same way on Linux.

MIT licence, see `LICENSE`.
