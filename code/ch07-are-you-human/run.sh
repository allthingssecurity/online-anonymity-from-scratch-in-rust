#!/bin/sh
# Writes the output that chapter 7 shows. Run it from anywhere.
set -eu
cd "$(dirname "$0")/.."
out=../results/raw
mkdir -p "$out"
cargo build -q --bins --examples
cargo run -q -- tickets --seed 7 > "$out/ch07-tickets.txt"
cargo run -q --example ch07-published > "$out/ch07-published.txt"

# The ticket site by itself, asked by curl. It needs port 8077.
note="$out/ch07-site.txt"
../target/debug/carbon site --seed 7 > "$note" &
site=$!
trap 'kill $site 2>/dev/null; wait $site 2>/dev/null || true' EXIT
address=
while [ -z "$address" ]; do
    if ! kill -0 $site 2>/dev/null; then
        echo "the site did not start: is port 8077 in use?" >&2
        exit 1
    fi
    sleep 0.2
    address=$(sed -n 's/^the ticket site is at //p' "$note")
done
curl -si "$address" | cut -c 1-72 | tr -d '\r' > "$out/ch07-curl.txt"
