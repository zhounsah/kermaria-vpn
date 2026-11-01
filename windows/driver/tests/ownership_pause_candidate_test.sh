#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
binary=$(mktemp "${TMPDIR:-/tmp}/kvp-pause-candidate.XXXXXXXX")
trap 'rm -f "$binary"' EXIT
"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -DKVP_STUB_RX -fsanitize=address,undefined -pthread \
    -I "$root/tests/ownership_pause_stubs" -I "$root" "$root/ndis_pause_candidate_lab.c" \
    "$root/ndis_lifecycle_lab.c" "$root/kvp_instance_registry_lab.c" \
    "$root/tests/ownership_pause_candidate_test.c" -o "$binary"
"$binary"
