#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
dir=$(mktemp -d)
trap 'rm -f "$dir/test"; rmdir "$dir"' EXIT
"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -Wno-multichar -fsanitize=address,undefined -pthread \
    -DKVP_LAB_DATA_CANDIDATE=1 -DKVP_LAB_CANDIDATE_ISOLATED=1 -I "$root/tests/control_stubs" -I "$root" \
    "$root/kvp_control_device_lab.c" "$root/tests/control_stubs/bridge.c" "$root/kvp_file_binding_lab.c" \
    "$root/kvp_instance_registry_lab.c" "$root/kvp_caps_lab.c" "$root/kvp_session_lease_lab.c" \
    "$root/kvp_session_state_lab.c" "$root/kvp_ipc_contract_lab.c" \
    "$root/kvp_rx_retirement_lab.c" "$root/ndis_rx_detached_lab.c" \
    "$root/tests/adversarial_candidate_publish_stop_test.c" -Wl,--wrap=KvpDataCandidatePublish -o "$dir/test"
timeout 30 "$dir/test"
