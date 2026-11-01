#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
binary=$(mktemp "${TMPDIR:-/tmp}/kvp-rx-detached.XXXXXXXX")
trap 'rm -f "$binary"' EXIT
"${CC:-cc}" -D_XOPEN_SOURCE=700 -std=c11 -Wall -Wextra -Werror -pthread \
    -fsanitize=address,undefined -I "$root/tests/stubs" -I "$root" \
    "$root/ndis_rx_detached_lab.c" "$root/tests/ownership_rx_detached_test.c" -o "$binary"
"$binary"
