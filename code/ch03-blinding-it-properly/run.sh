#!/bin/sh
# Writes the output that chapter 3 shows. Run it from anywhere.
set -eu
cd "$(dirname "$0")/.."
out=../results/raw
mkdir -p "$out"
cargo build -q --bins --examples
cargo run -q -- hash "slip 5" "slip 6" > "$out/ch03-hash.txt"
cargo run -q -- envelope --seed 3 "slip 5" > "$out/ch03-envelope.txt"
cargo run -q -- forge --seed 3 > "$out/ch03-forge.txt"
cargo run -q --example ch03-published > "$out/ch03-published.txt"
