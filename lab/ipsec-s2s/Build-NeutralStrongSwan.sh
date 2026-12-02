#!/usr/bin/env bash
set -eu
# The caller supplies an isolated build root containing the previously pinned
# strongSwan source snapshot. This never installs to the prefix or touches the
# historical source/build tree.
if [ "$#" -ne 2 ]; then echo 'isolated build root and build id required' >&2; exit 2; fi
root=$(cd "$1" && pwd)
case "$root" in *' '*) echo 'build root must not contain spaces' >&2; exit 2;; esac
case "$2" in neutral-strongswan-[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]-[0-9][0-9]) ;; *) echo 'invalid build id' >&2; exit 2;; esac
src="$root/source"
obj="$root/$2"
test -x "$src/configure"
test ! -e "$obj"
mkdir "$obj"
winroot=$(cygpath -m "$root")
export CFLAGS="-O2 -g0 -ffile-prefix-map=$root=/src/kvp-ipsec -ffile-prefix-map=$winroot=/src/kvp-ipsec"
export PYTHON=/c/PROGRA~1/Python314/python.exe
test -x "$PYTHON"
cd "$obj"
"$src/configure" --host=x86_64-w64-mingw32 --prefix=C:/ProgramData/KermariaVPN/strongswan \
  --disable-defaults --disable-dependency-tracking --enable-monolithic --enable-static --disable-shared \
  --enable-svc --enable-ikev1 --enable-ikev2 --enable-nonce --enable-openssl --enable-x509 \
  --enable-pem --enable-pkcs1 --enable-pkcs8 --enable-pubkey --enable-constraints --enable-revocation \
  --enable-winhttp --enable-socket-win --enable-kernel-wfp --enable-kernel-iph --enable-swanctl \
  --enable-vici --enable-counters --enable-pki > "$root/configure-$2.log" 2>&1 || {
    tail -n 40 "$root/configure-$2.log"; exit 1;
  }
make -j4 PYTHON="$PYTHON" > "$root/make-$2.log" 2>&1 || {
    grep -E 'error:|undefined reference|not found' "$root/make-$2.log" | tail -n 15 || true
    tail -n 20 "$root/make-$2.log"; exit 1;
  }
find "$obj/src" -type f \( -name charon-svc.exe -o -name swanctl.exe \) -print
