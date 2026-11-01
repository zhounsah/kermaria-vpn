#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
binary=$(mktemp "${TMPDIR:-/tmp}/kvp-data-status.XXXXXXXX")
trap 'rm -f "$binary"' EXIT
"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined \
    -I "$root/tests/ownership_status_stubs" -I "$root" "$root/kvp_data_status_lab.c" \
    "$root/tests/ownership_data_status_test.c" -o "$binary"
"$binary"
"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -Wno-multichar -fsanitize=address,undefined -pthread \
    -I "$root/tests/stubs" -I "$root" "$root/ndis_queue_lab.c" \
    "$root/tests/ownership_queue_outcome_test.c" -o "$binary"
"$binary"
