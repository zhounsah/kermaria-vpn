#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
binary=$(mktemp "${TMPDIR:-/tmp}/kvp-link-owner.XXXXXXXX")
trap 'rm -f "$binary"' EXIT
"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -Wno-multichar -pthread -fsanitize=address,undefined \
  -I "$root/tests/link_owner_stubs" -I "$root" \
  "$root/ndis_link_owner_trial_lab.c" "$root/tests/link_owner_trial_test.c" -o "$binary"
timeout 30 "$binary"
