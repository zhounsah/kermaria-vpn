#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
out="$root/../../.build/pnp-recovery"
mkdir -p "$out/tmp"
export TMPDIR="$out/tmp"
cc -std=c11 -Wall -Wextra -Werror -pthread -ffunction-sections -Wl,--gc-sections -fsanitize=address,undefined -DTRUE=1 -DKVP_STUB_RX=1 -DKVP_LAB_CANDIDATE_ISOLATED=1 -DKVP_LAB_DATA_CANDIDATE=1 -DKVP_LAB_REALDATA_TRIAL=1 -I "$root/tests/ownership_lease_stubs" -I "$root" "$root/kvp_instance_registry_lab.c" "$root/kvp_session_lease_lab.c" "$root/tests/pnp_recovery_registry.c" -o "$out/pnp_recovery_registry"
timeout 30 "$out/pnp_recovery_registry"
python3 "$root/tests/pnp_recovery_authority.py"
