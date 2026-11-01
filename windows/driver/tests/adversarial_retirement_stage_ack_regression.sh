#!/bin/sh
# LAB_ONLY: frozen pre-fix model must show the stale-stage claim transfer;
# current model must retain the claim until each stage is acknowledged.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
dir=$(mktemp -d)
trap 'rm -rf -- "$dir"' EXIT
git -C "$root" archive fb5bf35 -- windows/driver | tar -x -C "$dir"
cp "$root/windows/driver/tests/adversarial_retirement_stage_ack_test.c" "$dir/windows/driver/tests/"
cp "$root/windows/driver/tests/adversarial_retirement_stage_ack_test.sh" "$dir/windows/driver/tests/"
set +e
KVP_TEST_OLD_COMMIT_API=1 sh "$dir/windows/driver/tests/adversarial_retirement_stage_ack_test.sh" > "$dir/old.log" 2>&1
old_status=$?
set -e
cat "$dir/old.log"
if [ "$old_status" -ne 2 ] || ! grep -q 'ECHEC stages non acquittes' "$dir/old.log"; then
    echo "Ancien modele : contre-exemple attendu absent ou erreur ($old_status)" >&2
    exit 1
fi
echo 'LAB_ONLY: modele fb5bf35 refuse explicitement (code 2 attendu)'
if [ "${1:-}" = "--baseline-only" ]; then exit 0; fi
sh "$root/windows/driver/tests/adversarial_retirement_stage_ack_test.sh"
