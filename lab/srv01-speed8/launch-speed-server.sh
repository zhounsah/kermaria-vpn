#!/bin/sh
# LAB_ONLY. Launch the parent's unchanged bounded listener in this VM only.
set -eu
uuid=ee094c5c-0dd3-49cc-b040-d5a3a8811dea
test "$(cat /sys/class/dmi/id/product_uuid | tr 'A-F' 'a-f')" = "$uuid"
test "$(cat /sys/class/dmi/id/sys_vendor)" = "Microsoft Corporation"
test "$(cat /sys/class/dmi/id/product_name)" = "Virtual Machine"
mkdir -p /mnt/kvp-bench /root/kvp-speed8/lab/srv01-parent /root/kvp-speed8/lab/native-protocols
mount -o ro /dev/disk/by-label/KVP_BENCH /mnt/kvp-bench
cp /mnt/kvp-bench/srv01-parent/run_guest_speed_server.py /root/kvp-speed8/lab/srv01-parent/
cp /mnt/kvp-bench/native-protocols/speedtest_server.py /root/kvp-speed8/lab/native-protocols/
umount /mnt/kvp-bench
if pgrep -f '[r]un_guest_speed_server.py' >/dev/null; then
  echo 'BENCH_ALREADY_RUNNING' > /dev/tty1
  exit 1
fi
nohup python3 /root/kvp-speed8/lab/srv01-parent/run_guest_speed_server.py --lab-only --machine-id "$uuid" --output /root/kvp-speed8/server-results.json --minutes 60 >/root/kvp-speed8/server-benchmark.log 2>&1 </dev/null &
pid=$!
sleep 4
{
  echo 'LAB_ONLY BENCH RESULT'
  if kill -0 "$pid" 2>/dev/null; then echo 'BENCH_PROCESS_RUNNING'; else echo 'BENCH_PROCESS_FAILED'; fi
  cat /root/kvp-speed8/server-results.json 2>/dev/null || true
  ss -lnt | grep ':5201' || true
  if ! kill -0 "$pid" 2>/dev/null; then tail -n 10 /root/kvp-speed8/server-benchmark.log; fi
  echo 'BENCH_RESULT_END'
} > /dev/tty1
