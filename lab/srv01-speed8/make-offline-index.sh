#!/bin/sh
# LAB_ONLY : index APT plat pour les paquets déjà vérifiés.
set -eu
dir="${1:?Répertoire de paquets requis}"
case "$dir" in /mnt/c/Users/zhounsah/AppData/Local/Temp/kvp-speed8-*) ;; *) exit 2;; esac
cd "$dir"
: > Packages
for f in ./*.deb; do
    [ -f "$f" ] || continue
    dpkg-deb -f "$f" >> Packages
    printf 'Filename: %s\n' "${f#./}" >> Packages
    printf 'Size: %s\n' "$(stat -c %s "$f")" >> Packages
    printf 'SHA256: %s\n\n' "$(sha256sum "$f" | cut -d' ' -f1)" >> Packages
done
sha256sum ./*.deb > SHA256SUMS
