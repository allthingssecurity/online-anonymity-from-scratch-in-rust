#!/bin/sh
# Writes the output that chapter 5 shows. Run it from anywhere.
set -eu
cd "$(dirname "$0")/.."
out=../results/raw
mkdir -p "$out"
cargo build -q --bins
cargo run -q -- twice --seed 6 > "$out/ch05-twice.txt"
cargo run -q -- chances --seed 5 > "$out/ch05-chances.txt"
