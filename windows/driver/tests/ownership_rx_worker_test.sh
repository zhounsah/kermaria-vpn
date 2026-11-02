#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
binary=$(mktemp "${TMPDIR:-/tmp}/kvp-rx-worker.XXXXXXXX")
trap 'rm -f "$binary"' EXIT
"${CC:-cc}" -D_XOPEN_SOURCE=700 -std=c11 -Wall -Wextra -Werror -Wno-multichar -pthread \
    ${KVP_TRIAL_TEST_FLAGS:-} -DKVP_STUB_RX -DKVP_STUB_FAILURE_INJECTION -DKVP_LAB_DATA_CANDIDATE=1 -DKVP_LAB_CANDIDATE_ISOLATED=1 \
    -fsanitize=address,undefined -I "$root/tests/ownership_rx_worker_stubs" -I "$root" \
    "$root/kvp_instance_registry_lab.c" "$root/ndis_rx_detached_lab.c" \
    "$root/kvp_rx_retirement_lab.c" "$root/ndis_rx_worker_lab.c" \
    "$root/tests/ownership_rx_worker_test.c" -o "$binary"
timeout 15 "$binary"
