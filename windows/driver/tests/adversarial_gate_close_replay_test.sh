#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
dir=$(mktemp -d)
trap 'rm -f "$dir/gate.o" "$dir/test"; rmdir "$dir"' EXIT
common="-std=c11 -Wall -Wextra -Werror -Wno-multichar -DKVP_STUB_RX -fsanitize=address,undefined -pthread"
# Gate alone is compiled with a hook to pause before the real purge.
# shellcheck disable=SC2086
"${CC:-cc}" $common -DKvpNdisQueueClear=KvpTestQueueClear -I "$root/tests/stubs" -I "$root" \
    -c "$root/kvp_data_gate_lab.c" -o "$dir/gate.o"
# shellcheck disable=SC2086
"${CC:-cc}" $common -I "$root/tests/stubs" -I "$root" "$dir/gate.o" \
    "$root/kvp_ipc_contract_lab.c" "$root/ndis_queue_lab.c" "$root/ndis_oid_lab.c" \
    "$root/tests/adversarial_gate_close_replay_test.c" -o "$dir/test"
timeout 30 "$dir/test"
