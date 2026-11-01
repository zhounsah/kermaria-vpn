#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
dir=$(mktemp -d)
trap 'rm -f "$dir/test"; rmdir "$dir"' EXIT
"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -DKVP_IDENTITY_TEST \
    -fsanitize=address,undefined -pthread -I "$root" "$root/ndis_identity_lab.c" \
    "$root/ndis_instance_id_lab.c" "$root/tests/adversarial_identity_persistence_test.c" -o "$dir/test"
timeout 30 "$dir/test"
