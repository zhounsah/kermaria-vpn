#!/bin/sh
# LAB_ONLY : téléchargement sur le poste dans un état APT indépendant.
set -eu
root="${1:?Répertoire de travail isolé requis}"
mirror="${2:?Chemin WSL du miroir local requis}"
case "$root" in /tmp/kvp-speed8-*|/mnt/c/Users/zhounsah/AppData/Local/Temp/kvp-speed8-*) ;; *) echo 'Répertoire refusé' >&2; exit 2;; esac
mkdir -p "$root/lists/partial" "$root/archives/partial" "$root/etc" "$root/out"
: > "$root/status"
cat > "$root/etc/sources.list" <<EOF
deb [signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg] file:$mirror noble main universe
deb [signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg] file:$mirror noble-updates main universe
deb [signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg] file:$mirror noble-security main universe
EOF
cat > "$root/etc/apt.conf" <<EOF
APT::Architecture "amd64";
APT::Architectures { "amd64"; };
APT::Get::List-Cleanup "0";
APT::Install-Recommends "false";
Dir::Etc::sourcelist "$root/etc/sources.list";
Dir::Etc::sourceparts "-";
Dir::Etc::parts "-";
Acquire::Languages "none";
Dir::State::lists "$root/lists";
Dir::State::status "$root/status";
Dir::Cache::archives "$root/archives";
Dir::Cache::pkgcache "";
Dir::Cache::srcpkgcache "";
Debug::NoLocking "true";
APT::Update::Error-Mode "any";
EOF
export APT_CONFIG="$root/etc/apt.conf"
apt-get update
apt-get --print-uris -y --download-only --no-install-recommends install strongswan libstrongswan-standard-plugins xl2tpd wireguard-tools > "$root/uris.txt"
cp "$root/uris.txt" "$mirror/uris.txt"
printf 'Liste APT : %s\n' "$root/uris.txt"
