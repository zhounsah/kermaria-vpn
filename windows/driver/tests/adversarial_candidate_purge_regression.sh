#!/bin/sh
# LAB_ONLY: compare the frozen pre-fix source and the current source using
# fake IRPs, a fake queue and ASan/UBSan. No actual driver is loaded.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
dir=$(mktemp -d)
trap 'rm -rf -- "$dir"' EXIT
git -C "$root" archive 6231d52 -- windows/driver | tar -x -C "$dir"
# KVA1 publishes in the current candidate. The earlier candidate needed an
# explicit Publish in the test harness; freeze that historical harness too.
git -C "$root" show 926d446:windows/driver/tests/adversarial_candidate_purge_ioctl_test.c > "$dir/windows/driver/tests/adversarial_candidate_purge_ioctl_test.c"
git -C "$root" show 926d446:windows/driver/tests/adversarial_candidate_purge_ioctl_test.sh > "$dir/windows/driver/tests/adversarial_candidate_purge_ioctl_test.sh"
set +e
sh "$dir/windows/driver/tests/adversarial_candidate_purge_ioctl_test.sh" > "$dir/old.log" 2>&1
old_status=$?
set -e
cat "$dir/old.log"
if [ "$old_status" -ne 2 ] || ! grep -q 'ECHEC isolation, trame A visible par B' "$dir/old.log"; then
    echo "Ancien code : contre-exemple attendu absent ou erreur de banc ($old_status)" >&2
    exit 1
fi
echo 'LAB_ONLY: ancien commit 6231d52 refuse explicitement (code 2 attendu)'
sh "$root/windows/driver/tests/adversarial_candidate_purge_ioctl_test.sh"
