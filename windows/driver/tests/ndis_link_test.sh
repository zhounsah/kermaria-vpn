#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
binary=$(mktemp "${TMPDIR:-/tmp}/kvp-link-test.XXXXXX")
trap 'rm -f "$binary"' EXIT
"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined \
    -I "$root/tests/link_stubs" -I "$root" \
    "$root/ndis_link_lab.c" "$root/tests/ndis_link_test.c" -o "$binary"
"$binary"
