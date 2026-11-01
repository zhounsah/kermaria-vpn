#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
dir=$(mktemp -d)
trap 'rm -f "$dir/test"; rmdir "$dir"' EXIT
"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -Wno-multichar \
    -DKVP_LAB_DATA_CANDIDATE=1 -DKVP_LAB_CANDIDATE_ISOLATED=1 \
    -fsanitize=address,undefined -pthread \
    -I "$root/tests/ownership_lease_stubs" -I "$root" \
    "$root/kvp_instance_registry_lab.c" \
    "$root/tests/ownership_claim_transfer_test.c" -o "$dir/test"
timeout 15 "$dir/test"
