#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
dir=$(mktemp -d "${TMPDIR:-/tmp}/kvp-link-admission.XXXXXXXX")
trap 'rm -rf "$dir"' EXIT
"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -pthread \
  -I "$root/tests/stubs" -I "$root" \
  "$root/kvp_link_admission_lab.c" "$root/tests/kvp_link_admission_test.c" \
  -o "$dir/link-admission-test"
timeout 30 "$dir/link-admission-test"
