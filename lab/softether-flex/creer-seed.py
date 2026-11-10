#!/usr/bin/env python3
"""Crée un seed NoCloud LAB_ONLY ; dépendance locale : pycdlib."""
import argparse
import io
from pathlib import Path
import pycdlib


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--public-key', type=Path, required=True)
    p.add_argument('--name', choices=('kvp-flex-a', 'kvp-flex-b'), required=True)
    p.add_argument('--mac', choices=('00155DFA100A', '00155DFA100B'), required=True)
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args()
    key = a.public_key.read_text(encoding='utf-8').strip()
    if not key.startswith('ssh-ed25519 ') or '\n' in key or '\r' in key:
        raise SystemExit('clé publique Ed25519 invalide')
    ip = '198.18.250.10' if a.name.endswith('-a') else '198.18.250.11'
    mac = ':'.join(a.mac[i:i+2] for i in range(0, 12, 2)).lower()
    files = {
        'user-data': ('#cloud-config\nusers:\n  - name: kvplab\n    groups: [sudo]\n'
                      '    shell: /bin/bash\n    lock_passwd: true\n'
                      '    sudo: ["ALL=(ALL) NOPASSWD:ALL"]\n'
                      f'    ssh_authorized_keys:\n      - {key}\n'
                      'ssh_pwauth: false\n'
                      'runcmd:\n  - [sh, -c, "echo KVP_LAB_CLOUD_READY >/dev/ttyS0"]\n'),
        'meta-data': f'instance-id: {a.name}-20261110\nlocal-hostname: {a.name}\n',
        'network-config': ('version: 2\nethernets:\n  lab:\n'
                           f'    match:\n      macaddress: "{mac}"\n'
                           f'    addresses: [{ip}/24]\n    dhcp4: false\n    dhcp6: false\n'),
    }
    if a.output.exists():
        raise SystemExit('ISO déjà présente')
    iso = pycdlib.PyCdlib()
    iso.new(interchange_level=3, joliet=3, rock_ridge='1.09', vol_ident='CIDATA')
    for index, (name, content) in enumerate(files.items(), 1):
        data = content.encode('utf-8')
        iso.add_fp(io.BytesIO(data), len(data), iso_path=f'/FILE{index}.;1',
                   rr_name=name, joliet_path='/' + name)
    iso.write(str(a.output))
    iso.close()


if __name__ == '__main__':
    main()
