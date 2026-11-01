#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
dir=$(mktemp -d)
trap 'rm -f "$dir/test"; rmdir "$dir"' EXIT
"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -Wno-multichar -DKVP_STUB_RX \
    -fsanitize=address,undefined -pthread -I "$root/tests/ownership_lease_stubs" -I "$root" \
    "$root/kvp_session_lease_lab.c" "$root/kvp_file_binding_lab.c" "$root/kvp_instance_registry_lab.c" \
    "$root/tests/adversarial_lease_test.c" -o "$dir/test"
timeout 30 "$dir/test"
