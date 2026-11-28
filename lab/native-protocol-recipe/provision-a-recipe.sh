#!/usr/bin/env bash
# LAB_ONLY. Run locally as root, never via this repository's SSH control adapter.
set +x
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
base=/var/lib/kermaria-native-recipe
conf=/etc/kermaria-native-recipe
lib=/usr/local/lib/kermaria-native-recipe
units=/etc/systemd/system
names=(kermaria-recipe-ikev2 kermaria-recipe-ikev2-client kermaria-recipe-l2tp kermaria-recipe-l2tp-client)
services=(kermaria-recipe-ikev2.service kermaria-recipe-ikev2-client.service kermaria-recipe-l2tp-ipsec.service kermaria-recipe-l2tp-client.service kermaria-recipe-xl2tpd.service kermaria-recipe-xl2tpd-client.service)
die() { printf '%s\n' "$*" >&2; exit 1; }
[[ $(id -u) == 0 ]] || die 'root required'
check_pair() {
    python3 - "$1" "$2" <<'PY'
import json,subprocess,sys
def links(ns):
    a=json.loads(subprocess.check_output(['ip','-n',ns,'-j','-d','link','show']))
    assert {x['ifname'] for x in a} == {'lo','kvpr'}
    x=next(x for x in a if x['ifname']=='kvpr')
    assert x.get('linkinfo',{}).get('info_kind')=='veth' and 'master' not in x
    return x
a,b=map(links,sys.argv[1:])
assert a.get('link_index')==b['ifindex'] and b.get('link_index')==a['ifindex']
PY
}

if [[ ${1:-} == teardown ]]; then
    [[ $# == 1 && -f $base/owned-namespaces && -f $base/install-complete ]] || die 'no completed owned installation'
    exec 9>"$base/lock"; flock -n 9 || die 'adapter in use'
    # Check namespace identities and all recipe unit definitions before stopping anything.
    (cd / && sha256sum -c "$base/unit-hashes" >/dev/null) || die 'unit files changed; manual recovery required'
    while read -r ns inode; do
        [[ -e /run/netns/$ns && $(stat -Lc %i "/run/netns/$ns") == "$inode" ]] || die 'namespace identity changed'
    done < "$base/owned-namespaces"
    for ((i=${#services[@]}-1; i>=0; i--)); do systemctl stop "${services[i]}"; done
    for ns in "${names[@]}"; do
        [[ -z $(ip netns pids "$ns") ]] || die 'namespace still has processes; retained'
        ip -n "$ns" -j link show | python3 -c 'import json,sys; a=json.load(sys.stdin); sys.exit(0 if all(x["ifname"] in ("lo","kvpr") for x in a) else 1)' || die 'unexpected namespace interface; retained'
    done
    check_pair "${names[0]}" "${names[1]}" || die 'IKEv2 pair changed; retained'
    check_pair "${names[2]}" "${names[3]}" || die 'L2TP pair changed; retained'
    for ns in "${names[@]}"; do ip netns delete "$ns"; done
    printf '%s\n' 'Recipe units stopped and owned namespaces removed. Configuration, units, credentials and ledger retained for review; do not reuse without fresh provisioning.'
    exit 0
fi

[[ ${1:-} == install && $# == 4 ]] || die 'usage: provision-a-recipe.sh install SCOPE.json PPP.deb XL2TPD.deb | teardown'
scope=$2; ppp=$3; xl=$4
for cmd in ip nft systemctl nsenter mount dpkg-deb python3 openssl sha256sum; do command -v "$cmd" >/dev/null || die "missing tool: $cmd"; done
[[ -x /usr/sbin/charon-systemd && -x /usr/sbin/swanctl ]] || die 'charon-systemd or swanctl unavailable'
[[ -f $scope && -f $ppp && -f $xl ]] || die 'scope or package missing'
[[ $(dpkg-deb -f "$ppp" Package) == ppp && $(dpkg-deb -f "$xl" Package) == xl2tpd ]] || die 'incorrect package names'
arch=$(dpkg --print-architecture)
[[ $(dpkg-deb -f "$ppp" Architecture) == "$arch" && $(dpkg-deb -f "$xl" Architecture) == "$arch" ]] || die 'package architecture mismatch'
for path in "$base" "$conf" "$lib"; do [[ ! -e $path && ! -L $path ]] || die 'existing recipe state: refuse to overwrite'; done
for svc in "${services[@]}"; do [[ ! -e $units/$svc && ! -L $units/$svc ]] || die "unit already exists: $svc"; done
for ns in "${names[@]}"; do [[ ! -e /run/netns/$ns && ! -L /run/netns/$ns ]] || die "namespace already exists: $ns"; done

# Validate the exact adapter schema before any changes. No credentials on argv/output.
python3 - "$scope" <<'PY'
import datetime as d, json, re, sys, uuid
def pairs(a):
    v={}
    for k,x in a:
        if k in v: raise ValueError('duplicate key')
        v[k]=x
    return v
c=json.load(open(sys.argv[1]), object_pairs_hook=pairs)
assert set(c)=={'schema','mode','serverMachineId','organization','hub','notBefore','expiresAt'}
assert c['schema']=='kermaria-native-protocol-recipe-v1' and c['mode']=='LAB_ONLY'
assert all(isinstance(c[k],str) and re.fullmatch('[A-Za-z0-9_-]{1,64}',c[k]) for k in ('organization','hub'))
u=uuid.UUID(c['serverMachineId']); assert u.int and str(u)==c['serverMachineId']
a,b=(d.datetime.fromisoformat(c[k].replace('Z','+00:00')) for k in ('notBefore','expiresAt'))
assert a.utcoffset()==b.utcoffset()==d.timedelta(0) and a<=d.datetime.now(d.timezone.utc)<b
PY

install -d -m 700 "$base" "$conf" "$lib"
trap 'printf "%s\n" "Provisioning interrupted; partial recipe files retained for manual inspection. No cleanup attempted." >&2' ERR
install -m 600 "$scope" "$conf/config.json"
install -d -m 700 "$base/packages"
dpkg-deb -x "$ppp" "$base/packages"
dpkg-deb -x "$xl" "$base/packages"
[[ -x $base/packages/usr/sbin/xl2tpd && -x $base/packages/usr/sbin/pppd ]] || die 'package binaries not found'
find "$base/packages/usr/lib" -name pppol2tp.so -type f -print -quit | grep -q . || die 'pppol2tp.so missing'
secret=$(openssl rand -hex 32)
pppsecret=$(openssl rand -hex 32)

# Bench-only addresses in disconnected namespaces. No host address, route or bridge.
for ns in "${names[@]}"; do ip netns add "$ns"; done
for pair in 0 2; do
    server=${names[pair]}; peer=${names[pair+1]}
    ip -n "$server" link add kvpr type veth peer name kvpc netns "$peer"
    ip -n "$peer" link set dev kvpc name kvpr
done
for i in 0 1 2 3; do
    ns=${names[i]}; ip -n "$ns" link set lo up; ip -n "$ns" link set kvpr up
    case $i in 0) addr=198.18.0.1/30;; 1) addr=198.18.0.2/30;; 2) addr=198.18.0.5/30;; 3) addr=198.18.0.6/30;; esac
    ip -n "$ns" addr add "$addr" dev kvpr
    [[ -z $(ip -n "$ns" route show default) && -z $(ip -n "$ns" -6 route show default) ]] || die 'unexpected default route'
    printf '%s %s\n' "$ns" "$(stat -Lc %i "/run/netns/$ns")" >> "$base/owned-namespaces"
done
check_pair "${names[0]}" "${names[1]}" || die 'IKEv2 veth verification failed'
check_pair "${names[2]}" "${names[3]}" || die 'L2TP veth verification failed'
for ns in "${names[2]}" "${names[3]}"; do
    ip netns exec "$ns" nft -f - <<'NFT'
table inet recipe {
 chain input { type filter hook input priority filter; policy accept;
  udp dport 1701 ipsec in reqid 77 accept
  udp dport 1701 drop
 }
 chain output { type filter hook output priority filter; policy accept;
  udp dport 1701 ipsec out reqid 77 accept
  udp dport 1701 drop
 }
}
NFT
done

for side in ikev2 ikev2-client l2tp l2tp-client; do
    install -d -m 700 "$base/$side/swanctl" "$base/$side/run"
    case $side in
      ikev2) local_ip=198.18.0.1; remote_ip=198.18.0.2; conn=recipe-ikev2; version=2;;
      ikev2-client) local_ip=198.18.0.2; remote_ip=198.18.0.1; conn=recipe-ikev2-client; version=2;;
      l2tp) local_ip=198.18.0.5; remote_ip=198.18.0.6; conn=recipe-l2tp; version=1;;
      l2tp-client) local_ip=198.18.0.6; remote_ip=198.18.0.5; conn=recipe-l2tp-client; version=1;;
    esac
    if [[ $version == 1 ]]; then
        selectors='mode = transport
     reqid = 77
     local_ts = dynamic[udp/1701]
     remote_ts = dynamic[udp/1701]'
    else
        selectors="mode = tunnel
     local_ts = $local_ip/32
     remote_ts = $remote_ip/32"
    fi
    cat > "$base/$side/swanctl/swanctl.conf" <<EOF
connections {
 $conn {
  version = $version
  local_addrs = $local_ip
  remote_addrs = $remote_ip
  proposals = aes256-sha256-modp2048
  local { auth = psk
   id = $local_ip
  }
  remote { auth = psk
   id = $remote_ip
  }
  children {
   recipe-data {
     $selectors
     esp_proposals = aes256-sha256
     start_action = none
   }
  }
 }
}
secrets { ike-recipe { id-1 = $local_ip
 id-2 = $remote_ip
 secret = 0x$secret
} }
EOF
done

for side in l2tp l2tp-client; do
    install -d -m 700 "$base/$side/ppp" "$base/$side/xl2tpd" "$base/$side/overlay"
    printf '"recipe-client" "recipe-server" "%s" *\n' "$pppsecret" > "$base/$side/ppp/chap-secrets"
    if [[ $side == l2tp ]]; then
        cat > "$base/$side/xl2tpd/xl2tpd.conf" <<'EOF'
[global]
port = 1701
[lns default]
ip range = 198.18.1.2-198.18.1.2
local ip = 198.18.1.1
require authentication = yes
pppoptfile = /etc/ppp/options.recipe
length bit = yes
EOF
        extra=$'require-mschap-v2\nname recipe-server'
    else
        cat > "$base/$side/xl2tpd/xl2tpd.conf" <<'EOF'
[global]
port = 1701
[lac recipe]
lns = 198.18.0.5
pppoptfile = /etc/ppp/options.recipe
length bit = yes
EOF
        extra=$'user recipe-client\nname recipe-client'
    fi
    printf 'ipcp-accept-local\nipcp-accept-remote\nnoauth\nrefuse-pap\nrefuse-chap\nrefuse-mschap\nrefuse-eap\n%s\nhide-password\nmtu 1280\nmru 1280\nnodefaultroute\nnoipv6\nnoccp\nnoipdefault\n' "$extra" > "$base/$side/ppp/options.recipe"
    for part in sbin lib etc; do install -d -m 700 "$base/$side/overlay/$part/upper" "$base/$side/overlay/$part/work"; done
done
unset secret pppsecret

# Generated entrypoints accept only the fixed identifiers in the case statements.
cat > "$lib/charon" <<'SH'
#!/bin/sh
set -eu
case ${1:-} in ikev2|ikev2-client|l2tp|l2tp-client) side=$1;; *) exit 2;; esac
base=/var/lib/kermaria-native-recipe/$side
mount --make-rprivate /
mount -t tmpfs -o mode=0755,nosuid,nodev tmpfs /run
mount --bind "$base/swanctl" /etc/swanctl
exec /usr/sbin/charon-systemd
SH
cat > "$lib/load" <<'SH'
#!/bin/sh
set -eu
case ${1:-} in
 ikev2) unit=kermaria-recipe-ikev2.service;; ikev2-client) unit=kermaria-recipe-ikev2-client.service;;
 l2tp) unit=kermaria-recipe-l2tp-ipsec.service;; l2tp-client) unit=kermaria-recipe-l2tp-client.service;; *) exit 2;; esac
pid=$(systemctl show "$unit" -p MainPID --value)
case $pid in ''|*[!0-9]*|0|1) exit 1;; esac
i=0
while [ ! -S "/proc/$pid/root/run/charon.vici" ]; do
  kill -0 "$pid"; i=$((i+1)); [ "$i" -lt 100 ]; sleep .1
done
exec nsenter -t "$pid" -m -n /usr/sbin/swanctl --load-all --uri unix:///run/charon.vici
SH
cat > "$lib/xl2tpd" <<'SH'
#!/bin/sh
set -eu
case ${1:-} in l2tp|l2tp-client) side=$1;; *) exit 2;; esac
root=/var/lib/kermaria-native-recipe
base=$root/$side
mount --make-rprivate /
mount -t tmpfs -o mode=0755,nosuid,nodev tmpfs /run
for part in sbin lib etc; do
 case $part in sbin) target=/usr/sbin;; lib) target=/usr/lib;; etc) target=/etc;; esac
 mount -t overlay overlay -o "lowerdir=$root/packages$target:$target,upperdir=$base/overlay/$part/upper,workdir=$base/overlay/$part/work" "$target"
done
mkdir -p /etc/ppp /etc/xl2tpd
mount --bind "$base/ppp" /etc/ppp
mount --bind "$base/xl2tpd" /etc/xl2tpd
exec /usr/sbin/xl2tpd -D -c /etc/xl2tpd/xl2tpd.conf -p /run/xl2tpd.pid -C /run/xl2tpd-control
SH
chmod 700 "$lib/charon" "$lib/load" "$lib/xl2tpd"

for side in ikev2 ikev2-client l2tp l2tp-client; do
    case $side in ikev2) unit=${services[0]}; ns=${names[0]};; ikev2-client) unit=${services[1]}; ns=${names[1]};; l2tp) unit=${services[2]}; ns=${names[2]};; l2tp-client) unit=${services[3]}; ns=${names[3]};; esac
    cat > "$units/$unit" <<EOF
[Unit]
Description=Kermaria isolated recipe $side
ConditionPathExists=/run/netns/$ns
[Service]
Type=exec
PrivateMounts=yes
NetworkNamespacePath=/run/netns/$ns
ExecStartPre=/usr/bin/test -s $base/$side/swanctl/swanctl.conf
ExecStart=$lib/charon $side
ExecStartPost=$lib/load $side
KillMode=control-group
TimeoutStartSec=30
TimeoutStopSec=15
EOF
done
for side in l2tp l2tp-client; do
    if [[ $side == l2tp ]]; then unit=${services[4]}; ns=${names[2]}; dependency=${services[2]}; else unit=${services[5]}; ns=${names[3]}; dependency=${services[3]}; fi
    cat > "$units/$unit" <<EOF
[Unit]
Description=Kermaria isolated recipe xl2tpd $side
Requires=$dependency
After=$dependency
ConditionPathExists=/run/netns/$ns
[Service]
Type=exec
PrivateMounts=yes
NetworkNamespacePath=/run/netns/$ns
ExecStartPre=/usr/bin/test -s $base/$side/xl2tpd/xl2tpd.conf
ExecStart=$lib/xl2tpd $side
KillMode=control-group
# xl2tpd exits with status 1 on SIGTERM. Readback still requires a live
# MainPID and its UDP listener before reporting an enabled protocol.
SuccessExitStatus=1
TimeoutStopSec=15
EOF
done
unit_paths=()
for svc in "${services[@]}"; do unit_paths+=("$units/$svc"); done
chmod 644 "${unit_paths[@]}"
systemctl daemon-reload
for svc in "${services[@]}"; do
    [[ $(systemctl is-enabled "$svc" 2>/dev/null || :) == static ]] || die "unexpected enabled unit: $svc"
    [[ $(systemctl show "$svc" -p ActiveState --value) == inactive ]] || die "unexpected active unit: $svc"
done
python3 - "$conf/config.json" "$base/state.json" <<'PY'
import json,os,sys
c=json.load(open(sys.argv[1])); scope={k:c[k] for k in ('serverMachineId','organization','hub')}
with open(sys.argv[2],'x') as f:
 json.dump({'revision':1,'enabled':[],'pending':False,'scope':scope},f,separators=(',',':'))
 f.flush(); os.fsync(f.fileno())
PY
sha256sum "${unit_paths[@]}" > "$base/unit-hashes"
touch "$base/install-complete"
trap - ERR
printf '%s\n' 'LAB_ONLY provisioned; units stopped and not enabled. Secrets remain in root-only recipe files.'
