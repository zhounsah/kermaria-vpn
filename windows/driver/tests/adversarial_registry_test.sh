#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
dir=$(mktemp -d)
trap 'rm -f "$dir/test"; rmdir "$dir"' EXIT
"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -pthread \
    -I "$root/tests/ownership_stubs" -I "$root" "$root/kvp_instance_registry_lab.c" \
    "$root/tests/adversarial_registry_test.c" -o "$dir/test"
timeout 30 "$dir/test"
