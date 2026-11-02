#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
binary=$(mktemp "${TMPDIR:-/tmp}/kvp-link-revoke.XXXXXXXX")
trap 'rm -f "$binary"' EXIT
"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -Wno-multichar -fsanitize=address,undefined -pthread \
  -DKVP_STUB_RX -DKVP_LAB_DATA_CANDIDATE=1 -DKVP_LAB_CANDIDATE_ISOLATED=1 -DKVP_LAB_REALDATA_TRIAL=1 \
  -I "$root/tests/link_session_stubs" -I "$root" \
  "$root/ndis_link_owner_trial_lab.c" "$root/kvp_session_state_lab.c" \
  "$root/kvp_session_lease_lab.c" "$root/kvp_file_binding_lab.c" \
  "$root/kvp_instance_registry_lab.c" "$root/ndis_queue_lab.c" \
  "$root/tests/trial_link_revoke_gap_test.c" -o "$binary"
timeout 30 "$binary"
