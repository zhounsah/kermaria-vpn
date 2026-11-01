#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
binary=$(mktemp "${TMPDIR:-/tmp}/kvp-tx-access.XXXXXXXX")
trap 'rm -f "$binary"' EXIT
"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -Wno-multichar -DKVP_STUB_TX_METADATA \
    -DNDIS_SUPPORT_NDIS620=1 -DNDIS_SUPPORT_NDIS680=1 -fsanitize=address,undefined -pthread \
    -I "$root/tests/stubs" -I "$root" "$root/ndis_queue_lab.c" "$root/ndis_send_lab.c" \
    "$root/tests/ownership_tx_access_test.c" -o "$binary"
"$binary"
