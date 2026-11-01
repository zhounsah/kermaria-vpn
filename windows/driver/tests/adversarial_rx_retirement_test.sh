#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
dir=$(mktemp -d)
trap 'rm -f "$dir/test"; rmdir "$dir"' EXIT
"${CC:-cc}" -D_XOPEN_SOURCE=700 -std=c11 -Wall -Wextra -Werror -Wno-multichar -DKVP_STUB_RX \
    -DKVP_LAB_DATA_CANDIDATE=1 -DKVP_LAB_CANDIDATE_ISOLATED=1 -fsanitize=address,undefined -pthread \
    -I "$root/tests/ownership_data_stubs" -I "$root" "$root/kvp_instance_registry_lab.c" \
    "$root/ndis_rx_detached_lab.c" "$root/kvp_rx_retirement_lab.c" \
    "$root/tests/adversarial_rx_retirement_test.c" -o "$dir/test"
timeout 30 "$dir/test"
