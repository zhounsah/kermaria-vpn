#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
binary=$(mktemp "${TMPDIR:-/tmp}/kvp-readiness.XXXXXXXX")
trap 'rm -f "$binary"' EXIT
"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -pthread \
  -I "$root/tests/link_owner_stubs" -I "$root" \
  "$root/kvp_readiness_contract_trial_lab.c" "$root/tests/readiness_contract_trial_test.c" -o "$binary"
timeout 30 "$binary"
