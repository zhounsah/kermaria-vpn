#!/usr/bin/env bash
# LAB_ONLY : charge en rafale limitée à lo dans un namespace éphémère.
set -euo pipefail
if [[ ${1:-} == --inside ]]; then
    ip link set lo up
    exec /usr/bin/time -v -o "$2/resources.txt" timeout 90s cargo test -p kvp-transport-quic --locked --offline --test saturation benchmark_burst -- --ignored --nocapture
fi
cd "$(dirname "$0")/../.."
out=${1:?« répertoire de sortie requis »}
mkdir -p "$out"
out=$(cd "$out" && pwd)
{
  printf 'LAB_ONLY ; namespace réseau éphémère ; rafale sur lo uniquement\n'
  date -u '+UTC %Y-%m-%dT%H:%M:%SZ'
  uname -a
  rustc --version
  cargo --version
  sha256sum Cargo.lock crates/kvp-transport-quic/src/lib.rs crates/kvp-transport-quic/src/datagram.rs crates/kvp-transport-quic/tests/saturation.rs
} > "$out/environment.txt"
cargo test -p kvp-transport-quic --locked --offline --test saturation --no-run > "$out/build.txt" 2>&1
unshare -n bash "$PWD/lab/linux/benchmark-transport-saturation.sh" --inside "$out" > "$out/results.txt" 2>&1
