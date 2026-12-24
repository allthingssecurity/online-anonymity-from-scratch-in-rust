#!/bin/sh
# Writes the output that chapter 1 shows. Run it from anywhere.
set -eu
cd "$(dirname "$0")/.."
out=../results/raw
mkdir -p "$out"
cargo build -q
cargo run -q -- pencil > "$out/ch01-pencil.txt"
cargo run -q -- pencil 2 5 > "$out/ch01-pencil-2-5.txt"
