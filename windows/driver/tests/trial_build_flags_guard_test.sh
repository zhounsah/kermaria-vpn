#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
log=$(mktemp "${TMPDIR:-/tmp}/kvp-trial-flags.XXXXXXXX")
trap 'rm -f "$log"' EXIT
for options in "-DKVP_LAB_DATA_CANDIDATE=0" "-DKVP_LAB_DATA_CANDIDATE=1"; do
  if "${CC:-cc}" -std=c11 -DKVP_STUB_RX=1 -DKVP_LAB_REALDATA_TRIAL=1 $options \
    -I "$root/tests/ownership_data_stubs" -I "$root" \
    -fsyntax-only "$root/ndis_data_candidate_lab.c" > "$log" 2>&1; then
    echo "Trial accepted without isolated candidate: $options" >&2; exit 1
  fi
  grep -q "Real data trial requires isolated candidate" "$log"
done
echo "LAB_ONLY: trial requires candidate and isolated build flags"
