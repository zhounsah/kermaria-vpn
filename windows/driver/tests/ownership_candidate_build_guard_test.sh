#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
if "${CC:-cc}" -std=c11 -DKVP_STUB_RX -DKVP_LAB_DATA_CANDIDATE=1 \
    -I "$root/tests/ownership_data_stubs" -I "$root" -fsyntax-only "$root/ndis_data_candidate_lab.c" >/dev/null 2>&1; then
    echo 'Erreur : injection candidate sans marqueur isolé acceptée.' >&2
    exit 1
fi
"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -DKVP_STUB_RX -DKVP_LAB_DATA_CANDIDATE=0 \
    -I "$root/tests/ownership_data_stubs" -I "$root" -fsyntax-only "$root/ndis_data_candidate_lab.c"
"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -DKVP_STUB_RX -DKVP_LAB_DATA_CANDIDATE=1 \
    -DKVP_LAB_CANDIDATE_ISOLATED=1 -I "$root/tests/ownership_data_stubs" -I "$root" \
    -fsyntax-only "$root/ndis_data_candidate_lab.c"
echo 'LAB_ONLY: single-macro injection rejected; isolated candidate accepted by test compiler'
