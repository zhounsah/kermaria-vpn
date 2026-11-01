#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
dir=$(mktemp -d)
trap 'rm -f "$dir/test"; rmdir "$dir"' EXIT
"${CC:-cc}" -D_XOPEN_SOURCE=700 -std=c11 -Wall -Wextra -Werror -pthread \
    -fsanitize=address,undefined -I "$root/tests/stubs" -I "$root" \
    "$root/ndis_rx_detached_lab.c" "$root/tests/adversarial_detached_fifo_test.c" -o "$dir/test"
timeout 30 "$dir/test"
