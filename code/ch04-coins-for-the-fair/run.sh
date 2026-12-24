#!/bin/sh
# Writes the output that chapter 4 shows. Run it from anywhere.
set -eu
cd "$(dirname "$0")/.."
out=../results/raw
mkdir -p "$out"
cargo build -q --bins
cargo run -q -- buy --seed 4 > "$out/ch04-buy.txt"
cargo run -q -- fair --seed 4 > "$out/ch04-fair.txt"
cargo run -q -- cheat --seed 4 > "$out/ch04-cheat.txt"
