#!/bin/sh
# Writes the output that chapter 2 shows. Run it from anywhere.
set -eu
cd "$(dirname "$0")/.."
mkdir -p ../results/raw
out=$(cd ../results/raw && pwd)
cargo build -q --bins --examples
carbon=$(cd ../target/debug && pwd)/carbon
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

for clock in 33 1040399 1099503239183 1152921423002469787; do
    "$carbon" split "$clock"
done > "$out/ch02-split.txt"

# Keys and signatures go to a folder that is thrown away.
cd "$work"
"$carbon" keygen --seed 2 bank > "$out/ch02-keygen.txt"
"$carbon" sign bank.secret 5 slip.signature > "$out/ch02-sign.txt"
"$carbon" open bank.public slip.signature > "$out/ch02-open.txt"
cd - > /dev/null
cargo run -q --example ch02-published > "$out/ch02-published.txt"
