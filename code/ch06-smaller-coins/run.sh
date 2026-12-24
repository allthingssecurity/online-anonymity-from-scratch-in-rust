#!/bin/sh
# Writes the output that chapter 6 shows. Run it from anywhere.
set -eu
cd "$(dirname "$0")/.."
out=../results/raw
mkdir -p "$out"
cargo build -q --bins --examples
cargo run -q -- points > "$out/ch06-points.txt"
cargo run -q -- points 9 8 > "$out/ch06-points-9-8.txt"
cargo run -q -- smallcoin --seed 6 > "$out/ch06-smallcoin.txt"
cargo run -q -- sizes --seed 6 > "$out/ch06-sizes.txt"
cargo run -q -- marked --seed 6 > "$out/ch06-marked.txt"
cargo run -q --example ch06-published > "$out/ch06-published.txt"
