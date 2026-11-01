#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
binary=$(mktemp "${TMPDIR:-/tmp}/kvp-session-state.XXXXXXXX")
trap 'rm -f "$binary"' EXIT
"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -Wno-multichar -DKVP_STUB_RX -fsanitize=address,undefined -pthread \
    -I "$root/tests/ownership_lease_stubs" -I "$root" \
    "$root/kvp_session_state_lab.c" "$root/kvp_session_lease_lab.c" \
    "$root/kvp_file_binding_lab.c" "$root/kvp_instance_registry_lab.c" \
    "$root/ndis_queue_lab.c" "$root/tests/ownership_session_state_test.c" -o "$binary"
"$binary"
