#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
dir=$(mktemp -d)
trap 'rm -f "$dir/adapter_model" "$dir/ipc_frame"; rmdir "$dir"' EXIT
for test in adapter_model ipc_frame; do
    "${CC:-cc}" -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined \
        -I "$root/prototype" "$root/prototype/frame_queue.c" \
        "$root/prototype/$test.c" "$root/tests/${test}_test.c" -o "$dir/$test"
    "$dir/$test"
done
