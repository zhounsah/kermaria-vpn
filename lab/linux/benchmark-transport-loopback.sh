#!/usr/bin/env bash
# LAB_ONLY, boucle locale : aucune configuration réseau ni privilège nécessaire.
set -euo pipefail
cd "$(dirname "$0")/../.."
out=${1:?« répertoire de sortie requis »}
mkdir -p "$out"
out=$(cd "$out" && pwd)
: "${KVP_BENCH_ROUNDS:=500}"
export KVP_BENCH_ROUNDS
{
  printf 'LAB_ONLY, échanges QUIC sur 127.0.0.1, binaire de test debug\n'
  date -u '+UTC %Y-%m-%dT%H:%M:%SZ'
  uname -a
  rustc --version
  cargo --version
  printf 'rounds=%s\n' "$KVP_BENCH_ROUNDS"
  sha256sum Cargo.lock crates/kvp-transport-quic/src/lib.rs crates/kvp-transport-quic/src/datagram.rs crates/kvp-transport-quic/tests/loopback.rs
} > "$out/environment.txt"
cargo test -p kvp-transport-quic --locked --offline --test loopback --no-run > "$out/build.txt" 2>&1
/usr/bin/time -v -o "$out/resources.txt" cargo test -p kvp-transport-quic --locked --offline --test loopback benchmark_loopback_stop_and_wait -- --ignored --nocapture > "$out/results.txt" 2>&1
