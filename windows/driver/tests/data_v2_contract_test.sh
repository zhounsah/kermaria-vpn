#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
dir=$(mktemp -d)
trap 'rm -f "$dir/test"; rmdir "$dir"' EXIT
"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined \
 "$root/kvp_data_v2_lab.c" "$root/tests/data_v2_contract_test.c" -I "$root" -o "$dir/test"
"$dir/test"
