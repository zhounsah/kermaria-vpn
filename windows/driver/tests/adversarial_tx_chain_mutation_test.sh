#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
dir=$(mktemp -d "${TMPDIR:-/tmp}/kvp-tx-chain.XXXXXXXX")
trap 'rm -rf "$dir"' EXIT
"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -Wno-multichar \
    -DKVP_STUB_QUEUE_HOOK -fsanitize=address,undefined -pthread \
    -I "$root/tests/stubs" -I "$root" \
    "$root/ndis_queue_lab.c" "$root/tests/adversarial_tx_chain_mutation_test.c" \
    -o "$dir/tx-chain-test"
timeout 30 "$dir/tx-chain-test"
