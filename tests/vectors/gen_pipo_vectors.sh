#!/usr/bin/env bash
# Regenerates pipo_vectors.h with the official PIPO reference code
# (https://github.com/PIPO-Blockcipher/PIPO-Blockcipher, pinned commit below).
# Needs git, a host C compiler (CC, default cc) and network access.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
REF_URL=https://github.com/PIPO-Blockcipher/PIPO-Blockcipher
REF_COMMIT=0c5d65fae24caed22ff59a19452b43f154fa2a17
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
git clone -q "$REF_URL" "$T/ref"
git -C "$T/ref" checkout -q "$REF_COMMIT"
# Drop the DEBUG trace output and rename the reference main().
tr -d '\r' < "$T/ref/PIPO_reference_bitslice.c" |
	sed -e 's/^#define DEBUG$//' -e 's/^int main(void) {/int pipo_ref_main(void) {/' > "$T/pipo_ref_nodebug.c"
"${CC:-cc}" -O1 -w -I"$T" -o "$T/gen_pipo" "$HERE/gen_pipo.c"
"$T/gen_pipo" > "$HERE/pipo_vectors.h"
grep -q '0x6B,0x6B,0x29,0x81,0xAD,0x5D,0x03,0x27' "$HERE/pipo_vectors.h" ||
	{ echo "reference test vector not reproduced" >&2; exit 1; }
echo "wrote $HERE/pipo_vectors.h"
