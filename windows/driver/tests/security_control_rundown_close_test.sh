#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
binary=$(mktemp "${TMPDIR:-/tmp}/kvp-rundown-close.XXXXXXXX")
trap 'rm -f "$binary"' EXIT
"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -pthread \
    -I "$root/tests/control_stubs" -I "$root" "$root/kvp_control_device_lab.c" "$root/kvp_ipc_contract_lab.c" "$root/tests/control_stubs/bridge.c" \
    "$root/kvp_caps_lab.c" "$root/kvp_file_binding_lab.c" "$root/kvp_instance_registry_lab.c" \
    "$root/kvp_session_lease_lab.c" "$root/kvp_session_state_lab.c" "$root/tests/control_stubs/runtime.c" \
    "$root/tests/security_control_rundown_close_test.c" -Wno-multichar -o "$binary"
timeout 30 "$binary"
