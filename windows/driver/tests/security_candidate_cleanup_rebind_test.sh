#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
repo=$(CDPATH= cd -- "$root/../.." && pwd)
dir=$(mktemp -d)
trap 'rm -f "$dir/test" "$dir/baseline.c" "$dir/baseline-control.c"; rmdir "$dir"' EXIT
git -C "$repo" show e48ee19:windows/driver/kvp_session_state_lab.c > "$dir/baseline.c"
git -C "$repo" show e48ee19:windows/driver/kvp_control_device_lab.c > "$dir/baseline-control.c"
compile_run() {
    state=$1
    control=$2
    shift 2
    "${CC:-cc}" -std=c11 -Wall -Wextra -Werror -Wno-multichar -fsanitize=address,undefined -pthread \
        -DKVP_LAB_DATA_CANDIDATE=1 -DKVP_LAB_CANDIDATE_ISOLATED=1 "$@" \
        -I "$root/tests/control_stubs" -I "$root" \
        "$control" "$root/tests/control_stubs/bridge.c" "$root/kvp_file_binding_lab.c" \
        "$root/kvp_instance_registry_lab.c" "$root/kvp_caps_lab.c" "$root/kvp_session_lease_lab.c" \
        "$state" "$root/kvp_ipc_contract_lab.c" "$root/kvp_rx_retirement_lab.c" \
        "$root/ndis_rx_detached_lab.c" "$root/tests/security_candidate_cleanup_rebind_test.c" -o "$dir/test"
    timeout 30 "$dir/test"
}
compile_run "$dir/baseline.c" "$dir/baseline-control.c"
compile_run "$root/kvp_session_state_lab.c" "$root/kvp_control_device_lab.c" -DEXPECT_FIXED
