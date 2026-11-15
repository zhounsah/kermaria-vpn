#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
out="$root/../../.build/perf-v2"
mkdir -p "$out/tmp"
export TMPDIR="$out/tmp"
cc=${CC:-gcc}
for config in 8:0 8:1 256:1; do
  size=${config%:*}
  fast=${config#*:}
  "$cc" -std=c11 -Wall -Wextra -Werror -Wno-multichar -Wno-misleading-indentation -DLONG=int -DBOOLEAN=int -DEX_RUNDOWN_REF=int -DFALSE=0 -DKVP_DATA_V2=1 -DKVP_LAB_REALDATA_TRIAL=1 -DKVP_STUB_FAILURE_INJECTION -DKVP_STUB_QUEUE_HOOK -DKVP_NDIS_QUEUE_CAPACITY=$size -DKVP_DATA_V2_TX_FASTPATH=$fast -fsanitize=address,undefined -fno-omit-frame-pointer -pthread -I "$root/tests/stubs" -I "$root" "$root/ndis_queue_lab.c" "$root/tests/data_v2_queue_test.c" -o "$out/data_v2_queue_${size}_${fast}"
  "$out/data_v2_queue_${size}_${fast}"
done
