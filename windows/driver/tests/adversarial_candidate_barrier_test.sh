#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
dir=$(mktemp -d)
trap 'rm -f "$dir/test"; rmdir "$dir"' EXIT
"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -Wno-multichar -DKVP_STUB_RX \
    -DKVP_LAB_DATA_CANDIDATE=1 -DKVP_LAB_CANDIDATE_ISOLATED=1 -fsanitize=address,undefined -pthread \
    -I "$root/tests/adversarial_session_kernel_stubs" -I "$root" \
    "$root/kvp_session_state_lab.c" "$root/kvp_session_lease_lab.c" "$root/kvp_file_binding_lab.c" \
    "$root/kvp_instance_registry_lab.c" "$root/ndis_queue_lab.c" \
    "$root/tests/adversarial_candidate_barrier_test.c" -o "$dir/test"
timeout 30 "$dir/test"
