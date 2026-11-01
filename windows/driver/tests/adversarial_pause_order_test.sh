#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
dir=$(mktemp -d)
trap 'rm -f "$dir/test"; rmdir "$dir"' EXIT
"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -DKVP_STUB_RX -DKVP_PAUSE_TEST_HOOK \
    -fsanitize=address,undefined -pthread -I "$root/tests/ownership_pause_stubs" -I "$root" \
    "$root/ndis_pause_candidate_lab.c" "$root/ndis_lifecycle_lab.c" \
    "$root/kvp_file_binding_lab.c" "$root/kvp_instance_registry_lab.c" \
    "$root/tests/adversarial_pause_order_test.c" -o "$dir/test"
timeout 30 "$dir/test"
