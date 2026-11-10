#!/bin/sh
# LAB_ONLY: install only from the attached, pre-verified Ubuntu package ISO.
set -u
export DEBIAN_FRONTEND=noninteractive
log=/var/log/kvp-speed8-install.log
exec >"$log" 2>&1
trap 'rc=$?; if [ "$rc" -ne 0 ]; then echo "INSTALL_EARLY_EXIT=$rc" > /dev/tty1; tail -n 20 "$log" > /dev/tty1; fi' EXIT
echo 'LAB_ONLY INSTALL START'
mkdir -p /mnt/kvp-packages /var/lib/kvp-speed8/repo /var/lib/kvp-speed8/empty-sources
if ! mount -o ro /dev/disk/by-label/KVP_PACKAGES /mnt/kvp-packages; then
  echo 'INSTALL_MOUNT_FAILED' > /dev/tty1
  exit 1
fi
cp /mnt/kvp-packages/*.deb /var/lib/kvp-speed8/repo/ || exit 1
cd /var/lib/kvp-speed8/repo || exit 1
: > Packages
for f in ./*.deb; do
  dpkg-deb -f "$f" >> Packages || exit 1
  printf 'Filename: %s\n' "${f#./}" >> Packages
  printf 'Size: %s\n' "$(stat -c %s "$f")" >> Packages
  printf 'SHA256: %s\n\n' "$(sha256sum "$f" | cut -d' ' -f1)" >> Packages
done
printf '%s\n' 'deb [trusted=yes] file:/var/lib/kvp-speed8/repo ./' > /var/lib/kvp-speed8/sources.list
apt_opts='Dir::Etc::sourcelist=/var/lib/kvp-speed8/sources.list'
apt_dirs='Dir::Etc::sourceparts=/var/lib/kvp-speed8/empty-sources'
apt-get -o "$apt_opts" -o "$apt_dirs" update || exit 1
apt-get -y -o "$apt_opts" -o "$apt_dirs" -o Dpkg::Options::=--force-confold install charon-systemd strongswan-swanctl xl2tpd wireguard-tools
rc=$?
echo "APT_EXIT=$rc"
{
  echo 'LAB_ONLY INSTALL RESULT'
  echo "APT_EXIT=$rc"
  dpkg-query -W -f='${Package} ${Status} ${Version}\n' charon-systemd strongswan-swanctl xl2tpd wireguard-tools iperf3 2>/dev/null || true
  printf 'SMBIOS_UUID='; cat /sys/class/dmi/id/product_uuid
  printf 'SMBIOS_VENDOR='; cat /sys/class/dmi/id/sys_vendor
  printf 'SMBIOS_MODEL='; cat /sys/class/dmi/id/product_name
  printf 'CPUS='; nproc
  grep '^MemTotal:' /proc/meminfo
  echo 'INSTALL_END'
} > /dev/tty1
umount /mnt/kvp-packages || true
exit "$rc"
