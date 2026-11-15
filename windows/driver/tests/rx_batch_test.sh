#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
out="$root/../../logs.build/perf-v2"
mkdir -p "$out"
export TMPDIR="$out"
binary="$out/rx_batch_test"
object="$out/rx_batch_resources.o"
resources_binary="$out/rx_batch_resources_test"
trap 'rm -f "$binary" "$object" "$resources_binary"' EXIT
cc -std=c11 -Wall -Wextra -Werror -Wno-multichar -pthread \
  -DKVP_STUB_RX=1 -DKVP_STUB_FAILURE_INJECTION=1 -DKVP_LAB_DATA_CANDIDATE=1 \
  -DKVP_LAB_CANDIDATE_ISOLATED=1 -DKVP_LAB_REALDATA_TRIAL=1 -DKVP_DATA_V2=1 \
  -I "$root/tests/rx_batch_stubs" -I "$root" -c "$root/ndis_resources_lab.c" -o "$object"
cc -std=c11 -Wall -Wextra -Werror -Wno-multichar -pthread -fsanitize=address,undefined \
  -DKVP_STUB_RX=1 -DKVP_STUB_FAILURE_INJECTION=1 -DKVP_LAB_DATA_CANDIDATE=1 \
  -DKVP_LAB_CANDIDATE_ISOLATED=1 -DKVP_LAB_REALDATA_TRIAL=1 -DKVP_DATA_V2=1 \
  -I "$root/tests/rx_batch_stubs" -I "$root" \
  "$root/ndis_rx_batch_lab.c" "$root/ndis_resources_lab.c" "$root/ndis_lifecycle_lab.c" "$root/tests/rx_batch_test.c" -o "$binary"
timeout 15 "$binary"
cc -std=c11 -Wall -Wextra -Werror -Wno-multichar -pthread -fsanitize=address,undefined \
  -DKVP_STUB_RX=1 -DKVP_STUB_FAILURE_INJECTION=1 -DKVP_LAB_DATA_CANDIDATE=1 \
  -DKVP_LAB_CANDIDATE_ISOLATED=1 -DKVP_LAB_REALDATA_TRIAL=1 -DKVP_DATA_V2=1 \
  -I "$root/tests/rx_batch_stubs" -I "$root" \
  "$root/ndis_resources_lab.c" "$root/ndis_oid_lab.c" "$root/ndis_lifecycle_lab.c" \
  "$root/tests/rx_batch_resources_test.c" -o "$resources_binary"
timeout 15 "$resources_binary"
