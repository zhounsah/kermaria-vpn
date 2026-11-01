#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
binary=$(mktemp "${TMPDIR:-/tmp}/kvp-revoked-transfer.XXXXXXXX")
trap 'rm -f "$binary"' EXIT
"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -Wno-multichar -DKVP_STUB_RX -DKVP_LAB_DATA_CANDIDATE=1 -DKVP_LAB_CANDIDATE_ISOLATED=1 \
    -fsanitize=address,undefined -pthread -I "$root/tests/ownership_lease_stubs" -I "$root" \
    "$root/kvp_session_state_lab.c" "$root/kvp_session_lease_lab.c" "$root/kvp_file_binding_lab.c" \
    "$root/kvp_instance_registry_lab.c" "$root/ndis_queue_lab.c" "$root/tests/security_revoked_claim_transfer_test.c" -o "$binary"
timeout 30 "$binary"
