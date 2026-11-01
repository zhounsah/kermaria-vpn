#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
dir=$(mktemp -d)
trap 'rm -f "$dir/state.o" "$dir/test"; rmdir "$dir"' EXIT
common="-std=c11 -Wall -Wextra -Werror -Wno-multichar -DKVP_STUB_RX -DKVP_LAB_DATA_CANDIDATE=1 -DKVP_LAB_CANDIDATE_ISOLATED=1 -fsanitize=address,undefined -pthread"
# Inject a scheduling hook only at the session's queue-purge call.
# shellcheck disable=SC2086
"${CC:-cc}" $common -DKvpNdisQueueClear=KvpRetireTestQueueClear -I "$root/tests/ownership_lease_stubs" -I "$root" \
    -c "$root/kvp_session_state_lab.c" -o "$dir/state.o"
# shellcheck disable=SC2086
"${CC:-cc}" $common -I "$root/tests/ownership_lease_stubs" -I "$root" "$dir/state.o" \
    "$root/kvp_session_lease_lab.c" "$root/kvp_file_binding_lab.c" "$root/kvp_instance_registry_lab.c" \
    "$root/ndis_queue_lab.c" "$root/tests/adversarial_retire_claim_test.c" -o "$dir/test"
timeout 15 "$dir/test"
