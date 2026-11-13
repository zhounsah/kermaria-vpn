#!/bin/sh
# LAB_ONLY, exécuté uniquement dans la VM serveur Speed8.
set -eu
install -d -m 0755 /run/sshd
install -d -m 0755 /etc/ssh/sshd_config.d
cat > /etc/ssh/sshd_config.d/00-kvp-speed8-lab.conf <<'EOF'
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
EOF
printf '%s\n' 'LAB_ONLY SSH SPEED8'
if /usr/sbin/sshd -t; then echo 'SSHD_CONFIG_OK'; else echo 'SSHD_CONFIG_FAILED'; fi
/usr/sbin/sshd -T | grep -E '^(passwordauthentication|permitrootlogin|pubkeyauthentication) ' || true
systemctl restart ssh.service || true
printf 'SERVICE_SSH: '
systemctl is-active ssh.service || true
printf 'STATUS_COMPTE: '
passwd -S kvplab 2>/dev/null | cut -d' ' -f1-2 || true
printf '%s\n' 'LISTENERS:'
ss -lnt | grep ':22 ' || true
printf '%s\n' 'LAB_ONLY SSH END'
