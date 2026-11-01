#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
binary=$(mktemp "${TMPDIR:-/tmp}/kvp-data-bridge.XXXXXXXX")
trap 'rm -f "$binary"' EXIT
"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -Wno-multichar -DKVP_STUB_RX -fsanitize=address,undefined -pthread \
    -I "$root/tests/ownership_data_stubs" -I "$root" \
    "$root/kvp_data_bridge_lab.c" "$root/kvp_data_gate_lab.c" \
    "$root/kvp_file_binding_lab.c" "$root/kvp_instance_registry_lab.c" \
    "$root/kvp_ipc_contract_lab.c" "$root/ndis_queue_lab.c" "$root/ndis_oid_lab.c" \
    "$root/ndis_lifecycle_lab.c" "$root/tests/ownership_data_bridge_test.c" -o "$binary"
"$binary"
