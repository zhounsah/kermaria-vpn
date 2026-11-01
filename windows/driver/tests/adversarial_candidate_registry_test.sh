#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
dir=$(mktemp -d)
trap 'rm -f "$dir/test" "$dir/off.o" "$dir/symbols"; rmdir "$dir"' EXIT
common="-std=c11 -Wall -Wextra -Werror -Wno-multichar -DKVP_STUB_RX -fsanitize=address,undefined -pthread"
# Build without the opt-in macro and check that no candidate entry point exists.
# shellcheck disable=SC2086
"${CC:-cc}" $common -I "$root/tests/ownership_lease_stubs" -I "$root" -c "$root/kvp_session_state_lab.c" -o "$dir/off.o"
nm -g --defined-only "$dir/off.o" > "$dir/symbols"
if grep -q 'KvpDataCandidate' "$dir/symbols"; then echo 'Candidate symbols present with flag off' >&2; exit 1; fi
# shellcheck disable=SC2086
"${CC:-cc}" $common -DKVP_LAB_DATA_CANDIDATE=1 -I "$root/tests/ownership_lease_stubs" -I "$root" \
    "$root/kvp_session_state_lab.c" "$root/kvp_session_lease_lab.c" "$root/kvp_file_binding_lab.c" \
    "$root/kvp_instance_registry_lab.c" "$root/ndis_queue_lab.c" \
    "$root/tests/adversarial_candidate_registry_test.c" -o "$dir/test"
timeout 30 "$dir/test"
