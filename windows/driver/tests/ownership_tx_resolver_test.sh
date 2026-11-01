#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
binary=$(mktemp "${TMPDIR:-/tmp}/kvp-tx-resolver.XXXXXXXX")
trap 'rm -f "$binary"' EXIT
"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -DKVP_LAB_DATA_CANDIDATE=1 -DKVP_LAB_CANDIDATE_ISOLATED=1 -DKVP_STUB_RX \
    -fsanitize=address,undefined -pthread -I "$root/tests/ownership_data_stubs" -I "$root" \
    "$root/ndis_data_candidate_lab.c" "$root/tests/ownership_tx_resolver_test.c" -o "$binary"
"$binary"
