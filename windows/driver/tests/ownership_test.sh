#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
binary=$(mktemp "${TMPDIR:-/tmp}/kvp-ownership-test.XXXXXX")
trap 'rm -f "$binary"' EXIT
"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -pthread \
    -I "$root/tests/ownership_stubs" -I "$root" \
    "$root/kvp_instance_registry_lab.c" "$root/tests/ownership_registry_test.c" -o "$binary"
"$binary"
"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -pthread \
    -I "$root/tests/ownership_stubs" -I "$root" \
    "$root/kvp_instance_registry_lab.c" "$root/kvp_file_binding_lab.c" \
    "$root/tests/ownership_file_claim_order_test.c" -o "$binary"
"$binary"
"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -pthread \
    -I "$root/tests/ownership_stubs" -I "$root" \
    "$root/kvp_instance_registry_lab.c" "$root/kvp_file_binding_lab.c" \
    "$root/tests/ownership_binding_test.c" -o "$binary"
"$binary"
