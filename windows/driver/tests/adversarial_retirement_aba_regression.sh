#!/bin/sh
# LAB_ONLY: compare the frozen pre-fix model and current model using NDIS
# doubles. No driver or external state is touched.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
dir=$(mktemp -d)
trap 'rm -rf -- "$dir"' EXIT
git -C "$root" archive d79484a -- windows/driver | tar -x -C "$dir"
cp "$root/windows/driver/tests/adversarial_retirement_aba_test.c" "$dir/windows/driver/tests/"
cp "$root/windows/driver/tests/adversarial_retirement_aba_test.sh" "$dir/windows/driver/tests/"
set +e
KVP_TEST_OLD_COMMIT_API=1 sh "$dir/windows/driver/tests/adversarial_retirement_aba_test.sh" > "$dir/old.log" 2>&1
old_status=$?
set -e
cat "$dir/old.log"
if [ "$old_status" -ne 2 ] || ! grep -q 'ECHEC ABA' "$dir/old.log"; then
    echo "Ancien modele : contre-exemple attendu absent ou erreur ($old_status)" >&2
    exit 1
fi
echo 'LAB_ONLY: modele d79484a refuse explicitement (code 2 attendu)'
if [ "${1:-}" = "--baseline-only" ]; then exit 0; fi
sh "$root/windows/driver/tests/adversarial_retirement_aba_test.sh"
