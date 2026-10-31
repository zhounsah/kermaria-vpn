#!/usr/bin/env bash
# LAB_ONLY : loopback d'un namespace réseau éphémère, jamais le réseau hôte.
set -euo pipefail
if [[ ${1:-} == --inside ]]; then
    profile=$2
    out=$3
    ip link set lo up
    case "$profile" in
      normal) tc qdisc add dev lo root netem delay 0ms ;;
      loss1) tc qdisc add dev lo root netem loss 1% seed 42 ;;
      loss5) tc qdisc add dev lo root netem loss 5% seed 42 ;;
      reorder) tc qdisc add dev lo root netem delay 5ms 1ms reorder 25% 50% seed 42 ;;
      mtu1280) ip link set lo mtu 1280; tc qdisc add dev lo root netem delay 0ms ;;
      *) exit 2 ;;
    esac
    ip -details link show lo > "$out/link.txt"
    tc -s qdisc show dev lo > "$out/before.txt"
    set +e
    /usr/bin/time -v -o "$out/resources.txt" timeout 180s cargo test -p kvp-transport-quic --locked --offline --test loopback benchmark_loopback_stop_and_wait -- --ignored --nocapture > "$out/results.txt" 2>&1
    status=$?
    set -e
    tc -s qdisc show dev lo > "$out/after.txt"
    printf '%s\n' "$status" > "$out/exit-code.txt"
    exit "$status"
fi
cd "$(dirname "$0")/../.."
out=${1:?« répertoire de sortie requis »}
mkdir -p "$out"
out=$(cd "$out" && pwd)
: "${KVP_BENCH_ROUNDS:=50}"
export KVP_BENCH_ROUNDS
{
  printf 'LAB_ONLY ; namespace réseau éphémère ; netem sur lo uniquement\n'
  date -u '+UTC %Y-%m-%dT%H:%M:%SZ'
  uname -a
  rustc --version
  cargo --version
  tc -V
  printf 'rounds=%s\n' "$KVP_BENCH_ROUNDS"
  sha256sum Cargo.lock crates/kvp-transport-quic/src/lib.rs crates/kvp-transport-quic/src/datagram.rs crates/kvp-transport-quic/tests/loopback.rs
} > "$out/environment.txt"
cargo test -p kvp-transport-quic --locked --offline --test loopback --no-run > "$out/build.txt" 2>&1
failed=0
for profile in normal loss1 loss5 reorder mtu1280; do
    mkdir -p "$out/$profile"
    if ! unshare -n bash "$PWD/lab/linux/benchmark-transport-netem.sh" --inside "$profile" "$out/$profile"; then
        failed=1
    fi
done
exit "$failed"
