#!/bin/sh
# LAB_ONLY: metadata/counters only; never print WireGuard private keys or XFRM states.
set -u
test "$(cat /sys/class/dmi/id/product_uuid | tr 'A-F' 'a-f')" = ee094c5c-0dd3-49cc-b040-d5a3a8811dea || exit 1
umask 077
out=/root/kvp-speed8/protocol-traces.log
end=$(( $(date +%s) + 3600 ))
while [ "$(date +%s)" -lt "$end" ]; do
  {
    printf '\nLAB_ONLY_SAMPLE_UTC='; date -u +%FT%TZ
    echo 'IPSEC_SAS'
    swanctl --list-sas 2>&1 || true
    echo 'WIREGUARD_HANDSHAKES'
    wg show wg-speed8 latest-handshakes 2>&1 || true
    echo 'WIREGUARD_TRANSFERS'
    wg show wg-speed8 transfer 2>&1 || true
    echo 'PPP_INTERFACES_AND_COUNTERS'
    for p in /sys/class/net/ppp*; do
      [ -e "$p" ] || continue
      ip -s link show dev "${p##*/}" 2>&1 || true
    done
    echo 'SAMPLE_END'
  } >> "$out"
  sleep 2
done
