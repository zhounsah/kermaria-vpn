#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
dir=$(mktemp -d)
trap 'rm -f "$dir/test"; rmdir "$dir"' EXIT
if [ "${KVP_TEST_OLD_COMMIT_API:-0}" = 1 ]; then set -- -DKVP_TEST_OLD_COMMIT_API=1; else set --; fi
"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -Wno-multichar -DKVP_STUB_RX "$@" \
    -DKVP_LAB_DATA_CANDIDATE=1 -DKVP_LAB_CANDIDATE_ISOLATED=1 -fsanitize=address,undefined -pthread \
    -I "$root/tests/ownership_data_stubs" -I "$root" "$root/kvp_instance_registry_lab.c" \
    "$root/ndis_rx_detached_lab.c" "$root/kvp_rx_retirement_lab.c" \
    "$root/tests/adversarial_retirement_stage_ack_test.c" -o "$dir/test"
timeout 15 "$dir/test"
