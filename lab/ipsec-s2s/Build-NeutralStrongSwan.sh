#!/usr/bin/env bash
set -eu
# The caller supplies an isolated build root containing the previously pinned
# strongSwan source snapshot. This never installs to the prefix or touches the
# historical source/build tree.
if [ "$#" -ne 1 ]; then echo 'isolated build root required' >&2; exit 2; fi
root=$(cd "$1" && pwd)
case "$root" in *' '*) echo 'build root must not contain spaces' >&2; exit 2;; esac
src="$root/source"
obj="$root/neutral-strongswan-20261202-01"
test -x "$src/configure"
test ! -e "$obj"
mkdir "$obj"
winroot=$(cygpath -m "$root")
export CFLAGS="-O2 -g0 -ffile-prefix-map=$root=/src/kvp-ipsec -ffile-prefix-map=$winroot=/src/kvp-ipsec"
cd "$obj"
"$src/configure" --host=x86_64-w64-mingw32 --prefix=C:/ProgramData/KermariaVPN/strongswan \
  --disable-defaults --disable-dependency-tracking --enable-monolithic --enable-static --disable-shared \
  --enable-svc --enable-ikev1 --enable-ikev2 --enable-nonce --enable-openssl --enable-x509 \
  --enable-pem --enable-pkcs1 --enable-pkcs8 --enable-pubkey --enable-constraints --enable-revocation \
  --enable-winhttp --enable-socket-win --enable-kernel-wfp --enable-kernel-iph --enable-swanctl \
  --enable-vici --enable-counters --enable-pki > "$root/configure-neutral-01.log" 2>&1 || {
    tail -n 40 "$root/configure-neutral-01.log"; exit 1;
  }
make -j4 PYTHON='"/c/Program Files/Python314/python.exe"' > "$root/make-neutral-01.log" 2>&1 || {
    grep -E 'error:|undefined reference|not found' "$root/make-neutral-01.log" | tail -n 15 || true
    tail -n 20 "$root/make-neutral-01.log"; exit 1;
  }
find "$obj/src" -type f \( -name charon-svc.exe -o -name swanctl.exe \) -print
