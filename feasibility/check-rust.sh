#!/bin/sh
set -eu
cd "$(dirname "$0")"
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
rustc --edition 2024 -D warnings reference.rs -o "$d/ref"
rustc --edition 2024 -D warnings compare.rs -o "$d/compare"
cd "$d"
./ref > first 2>first.err
./ref > second 2>second.err
if [ -s first.err ] || [ -s second.err ]; then
    cat first.err second.err >&2
    exit 1
fi
echo 'Rust-only replay:'
./compare first second

reject() {
    if ./compare "$1" "$2" 2>error; then
        echo "unexpected match: $1 $2" >&2
        exit 1
    fi
    if ! grep -Fq "$3" error; then
        cat error >&2
        exit 1
    fi
    printf 'Rejected %s vs %s: %s\n' "$1" "$2" "$3"
}

sed '$d' second > missing
sed '101p' second > duplicate
sed 's/^100,100$/100,99/' second > wrong
cat second second > extra
sed '1s/^0/00/' second > malformed
reject first missing 'candidate: missing input 255'
reject first duplicate 'candidate: expected row 101,100'
reject first wrong 'candidate: input 100, expected 100, got 99'
reject first extra 'candidate: extra data after input 255'
reject first malformed 'candidate: expected row 0,0'
reject wrong wrong 'reference: input 100, expected 100, got 99'
echo 'Rust-only: 6 negative controls rejected as expected'
