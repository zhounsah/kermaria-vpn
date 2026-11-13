#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
dir=$(mktemp -d)
trap 'rm -f "$dir/trial_queue_epoch"; rmdir "$dir"' EXIT
"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -Wno-multichar \
    -DKVP_LAB_REALDATA_TRIAL=1 -DKVP_STUB_QUEUE_HOOK \
    -DBOOLEAN=int -DEX_RUNDOWN_REF=int -DFALSE=0 \
    -fsanitize=address,undefined -pthread -I "$root/tests/stubs" -I "$root" \
    "$root/ndis_queue_lab.c" "$root/tests/trial_queue_epoch_test.c" -o "$dir/trial_queue_epoch"
"$dir/trial_queue_epoch"
