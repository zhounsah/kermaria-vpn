#!/bin/sh
# LAB_ONLY. Configure only the dedicated private Speed8 Linux guest.
set -eu
exec >/var/log/kvp-speed8-configure.log 2>&1
trap 'rc=$?; if [ "$rc" -ne 0 ]; then echo "CONFIG_FAILED=$rc" > /dev/tty1; tail -n 15 /var/log/kvp-speed8-configure.log > /dev/tty1; fi' EXIT
test "$(cat /sys/class/dmi/id/product_uuid | tr 'A-F' 'a-f')" = ee094c5c-0dd3-49cc-b040-d5a3a8811dea
mkdir -p /mnt/kvp-private /etc/swanctl/private /etc/swanctl/x509 /etc/swanctl/x509ca /etc/wireguard /var/lib/kvp-speed8/pki-public
mount -o ro /dev/disk/by-label/KVP_BENCH /mnt/kvp-private
install -m 0600 /mnt/kvp-private/server/server.key /etc/swanctl/private/server.pem
install -m 0644 /mnt/kvp-private/server/server.crt /etc/swanctl/x509/server.pem
install -m 0644 /mnt/kvp-private/server/ca.crt /etc/swanctl/x509ca/ca.pem
install -m 0600 /mnt/kvp-private/server/chap-secrets /etc/ppp/chap-secrets
install -m 0644 /mnt/kvp-private/server/lab.crl /var/lib/kvp-speed8/pki-public/lab.crl
install -m 0644 /mnt/kvp-private/server/ca.crt /var/lib/kvp-speed8/pki-public/ca.crt
{ echo '[Interface]'; echo 'Address = 10.254.86.1/32'; sed '1d' /mnt/kvp-private/server/wg.conf; } > /etc/wireguard/wg-speed8.conf
chmod 600 /etc/wireguard/wg-speed8.conf
umount /mnt/kvp-private
cat > /etc/ppp/options.kvp <<'EOF'
ipcp-accept-local
ipcp-accept-remote
require-mschap-v2
refuse-pap
refuse-chap
refuse-mschap
refuse-eap
name lab-server
mtu 1280
mru 1280
nodefaultroute
noipv6
noccp
noipdefault
hide-password
logfile /var/log/ppp.log
EOF
chmod 600 /etc/ppp/options.kvp
cat > /etc/xl2tpd/xl2tpd.conf <<'EOF'
[global]
port=1701
[lns default]
ip range=10.254.85.2-10.254.85.2
local ip=10.254.85.1
require authentication=yes
pppoptfile=/etc/ppp/options.kvp
length bit=yes
EOF
cat > /etc/swanctl/swanctl.conf <<'EOF'
connections {
 l2tp {
  version = 1
  local_addrs = 198.18.90.1
  remote_addrs = 198.18.90.2
  proposals = aes256-sha256-modp2048,aes256-sha256-ecp256
  local {
   auth = pubkey
   certs = server.pem
   id = 198.18.90.1
  }
  remote {
   auth = pubkey
   id = %any
  }
  children {
   data-l2tp {
    local_ts = 198.18.90.1[17/1701]
    remote_ts = 198.18.90.2[17/1701]
    mode = transport
    esp_proposals = aes256-sha256
    start_action = none
    dpd_action = clear
   }
  }
 }
 ikev2 {
  version = 2
  local_addrs = 198.18.90.1
  remote_addrs = 198.18.90.2
  proposals = aes256-sha256-modp2048,aes256-sha256-ecp256
  pools = windows
  local {
   auth = pubkey
   certs = server.pem
   id = vpn-gw.lab.invalid
  }
  remote {
   auth = pubkey
   id = %any
  }
  children {
   data-ikev2 {
    local_ts = 10.254.84.1/32
    remote_ts = dynamic
    mode = tunnel
    esp_proposals = aes256-sha256
    start_action = none
    dpd_action = clear
   }
  }
 }
}
pools {
 windows {
  addrs = 10.254.84.2
 }
}
EOF
ip address show dev lo | grep -q '10.254.84.1/32' || ip address add 10.254.84.1/32 dev lo
systemctl restart strongswan
swanctl --load-all
systemctl restart xl2tpd
systemctl restart wg-quick@wg-speed8
nohup python3 -m http.server 8080 --bind 198.18.90.1 --directory /var/lib/kvp-speed8/pki-public >/var/log/kvp-speed8-crl.log 2>&1 </dev/null &
{
  echo 'LAB_ONLY CONFIG RESULT'
  printf 'STRONGSWAN='; systemctl is-active strongswan
  printf 'XL2TPD='; systemctl is-active xl2tpd
  printf 'WIREGUARD='; systemctl is-active wg-quick@wg-speed8
  swanctl --list-conns
  wg show wg-speed8 endpoints
  ss -lntu | grep -E ':500 |:4500 |:1701 |:51820 |:8080 ' || true
  echo 'CONFIG_RESULT_END'
} > /dev/tty1
