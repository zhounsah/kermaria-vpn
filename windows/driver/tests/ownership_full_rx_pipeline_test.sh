#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
binary=$(mktemp "${TMPDIR:-/tmp}/kvp-full-rx.XXXXXXXX")
trap 'rm -f "$binary"' EXIT
"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -Wno-multichar -pthread \
    -DKVP_LAB_DATA_CANDIDATE=1 -DKVP_LAB_CANDIDATE_ISOLATED=1 \
    -fsanitize=address,undefined -I "$root/tests/ownership_full_rx_stubs" -I "$root" \
    "$root/kvp_control_device_lab.c" "$root/kvp_file_binding_lab.c" "$root/kvp_instance_registry_lab.c" \
    "$root/kvp_caps_lab.c" "$root/kvp_session_lease_lab.c" "$root/kvp_session_state_lab.c" \
    "$root/kvp_rx_retirement_lab.c" "$root/ndis_rx_detached_lab.c" "$root/ndis_rx_worker_lab.c" \
    "$root/kvp_ipc_contract_lab.c" "$root/tests/ownership_full_rx_pipeline_test.c" -o "$binary"
timeout 20 "$binary"
