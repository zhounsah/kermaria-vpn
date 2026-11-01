#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
binary=$(mktemp "${TMPDIR:-/tmp}/kvp-pause-ticket.XXXXXXXX")
trap 'rm -f "$binary"' EXIT
"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -pthread \
    -I "$root/tests/stubs" -I "$root" "$root/ndis_lifecycle_lab.c" \
    "$root/tests/ownership_lifecycle_ticket_test.c" -o "$binary"
"$binary"
"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -pthread \
    -I "$root/tests/ownership_data_stubs" -I "$root" "$root/ndis_lifecycle_lab.c" \
    "$root/kvp_instance_registry_lab.c" "$root/tests/ownership_lifecycle_reference_test.c" -o "$binary"
"$binary"
