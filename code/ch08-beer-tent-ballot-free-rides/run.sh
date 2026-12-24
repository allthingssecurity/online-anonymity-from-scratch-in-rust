#!/bin/sh
# Writes the output that chapter 8 shows. Run it from anywhere.
set -eu
cd "$(dirname "$0")/.."
out=$(cd .. && pwd)/results/raw
mkdir -p "$out"
cargo build -q --bins
carbon=$(cd .. && pwd)/target/debug/carbon
"$carbon" tent --seed 8 > "$out/ch08-tent.txt"
"$carbon" rides --seed 8 > "$out/ch08-rides.txt"

# The boxes and keys go to a folder that is thrown away.
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
"$carbon" vote --seed 8 prize > "$out/ch08-vote.txt"
"$carbon" count prize.box prize.public > "$out/ch08-count.txt"
# Somebody writes another band into the second line.
sed '2s/Low Tide$/Brass Hats/' prize.box > changed.box
"$carbon" count changed.box prize.public > "$out/ch08-count-changed.txt"
# The desk signs three ballots for people who never came.
"$carbon" vote --extra 3 --seed 8 extra > "$out/ch08-vote-extra.txt"
"$carbon" count extra.box extra.public > "$out/ch08-count-extra.txt"
