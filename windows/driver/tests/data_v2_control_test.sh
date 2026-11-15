#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
out="$root/../../logs.build/perf-v2"
tmp="$root/../../.build/perf-v2/tmp"
mkdir -p "$out" "$tmp"
export TMPDIR="$tmp"
for feature in 8 15; do
 if [ "$feature" = 8 ]; then size=8; fast=0; else size=256; fast=1; fi
 gcc -std=c11 -Wall -Wextra -Werror -Wno-multichar -Wno-unused-function -Wno-unused-variable -DLONG=int -fsanitize=address,undefined -pthread \
  -DKVP_DATA_V2=1 -DKVP_DATA_V2_FEATURES=$feature -DKVP_NDIS_QUEUE_CAPACITY=$size -DKVP_DATA_V2_TX_FASTPATH=$fast -DKVP_LAB_DATA_CANDIDATE=1 -DKVP_LAB_CANDIDATE_ISOLATED=1 -DKVP_LAB_REALDATA_TRIAL=1 -I "$root/tests/data_v2_control_stubs" -I "$root/tests/control_stubs" -I "$root" \
  "$root/kvp_control_device_lab.c" "$root/kvp_file_binding_lab.c" "$root/kvp_instance_registry_lab.c" "$root/kvp_caps_lab.c" "$root/kvp_session_lease_lab.c" "$root/kvp_session_state_lab.c" \
  "$root/kvp_rx_retirement_lab.c" "$root/ndis_rx_detached_lab.c" "$root/kvp_ipc_contract_lab.c" "$root/kvp_data_v2_lab.c" "$root/kvp_readiness_contract_trial_lab.c" "$root/tests/data_v2_control_test.c" -o "$tmp/data_v2_control_$feature"
 timeout 30 "$tmp/data_v2_control_$feature"
done
