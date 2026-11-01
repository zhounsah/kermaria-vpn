#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
binary=$(mktemp "${TMPDIR:-/tmp}/kvp-instance-id.XXXXXXXX")
trap 'rm -f "$binary"' EXIT
"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -DKVP_IDENTITY_TEST -fsanitize=address,undefined \
    -I "$root" "$root/ndis_instance_id_lab.c" "$root/tests/ownership_instance_id_test.c" -o "$binary"
"$binary"
