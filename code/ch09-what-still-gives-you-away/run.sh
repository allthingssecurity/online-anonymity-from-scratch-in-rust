#!/bin/sh
# Writes the output that chapter 9 shows. Run it from anywhere.
set -eu
cd "$(dirname "$0")/.."
out=../results/raw
mkdir -p "$out"
cargo build -q --bins
cargo run -q -- crowd --seed 9 > "$out/ch09-crowd.txt"
cargo run -q -- crowd fairs --seed 9 > "$out/ch09-fairs.txt"
cargo run -q -- crowd cures --seed 9 > "$out/ch09-cures.txt"
cargo run -q -- poster --seed 9 > "$out/ch09-poster.txt"
