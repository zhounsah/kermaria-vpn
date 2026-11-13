#!/bin/sh
set -eu
base=/var/tmp/kvp-native-protocols-20261110
runtime=/mnt/c/Users/zhounsah/AppData/Local/KermariaVPN/BuildRuns/client-protocols-20261110/lab-runtime
target=/mnt/d/KermariaVPN-Speed8-20261110
test ! -e "$target"
mkdir "$target"
mount -o loop,nosuid "$runtime/lab.ext4" "$base/disk"
trap 'umount "$base/disk"' EXIT
LD_LIBRARY_PATH="$base/disk/template/usr/lib/x86_64-linux-gnu" "$base/disk/template/usr/bin/qemu-img" convert -p -f raw -O vhdx "$runtime/windows-server2025-02.raw" "$target/client.vhdx"
ls -lh "$target/client.vhdx"
