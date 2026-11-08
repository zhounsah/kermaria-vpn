#!/usr/bin/env python3
"""Offline LAB_ONLY PFX, CRL and policy artifacts; no deployment."""
import argparse
import datetime as dt
import json
import os
import secrets
import subprocess
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtensionOID


def protected(path):
    path = Path(path).absolute()
    if os.name != 'nt' or not path.is_dir():
        raise ValueError('Répertoire Windows protégé requis')
    for item in (path, *path.parents):
        if item.is_symlink() or (item.stat().st_file_attributes & 0x400):
            raise ValueError('Point de réanalyse interdit')
    script = r'''$ErrorActionPreference='Stop'; $p=$env:KVP_LAB_PKI_ACL_PATH; $a=Get-Acl -LiteralPath $p; $u=[Security.Principal.WindowsIdentity]::GetCurrent().User; $s=[Security.Principal.SecurityIdentifier]::new('S-1-5-18'); if(-not $a.AreAccessRulesProtected){exit 2}; $owner=([Security.Principal.NTAccount]::new($a.Owner)).Translate([Security.Principal.SecurityIdentifier]); if($owner -ne $u -and $owner -ne $s){exit 3}; $r=@($a.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])); foreach($e in $r){if($e.AccessControlType -ne 'Allow' -or ($e.IdentityReference -ne $u -and $e.IdentityReference -ne $s)){exit 4}}; foreach($sid in @($u,$s)){if(-not ($r | Where-Object {$_.IdentityReference -eq $sid -and ($_.FileSystemRights -band [Security.AccessControl.FileSystemRights]::FullControl) -eq [Security.AccessControl.FileSystemRights]::FullControl})){exit 5}}'''
    env = dict(os.environ, KVP_LAB_PKI_ACL_PATH=str(path))
    subprocess.run(['pwsh.exe', '-NoProfile', '-NonInteractive', '-Command', script], check=True, capture_output=True, env=env)
    git = subprocess.run(['git', '-C', str(path), 'rev-parse', '--is-inside-work-tree'], capture_output=True, text=True)
    if git.returncode == 0 and git.stdout.strip() == 'true':
        raise ValueError('Répertoire dans un dépôt Git interdit')
    return path


def read_file(base, name):
    path = base / name
    if not path.is_file() or path.is_symlink() or (path.stat().st_file_attributes & 0x400):
        raise ValueError('Fichier manquant ou point de réanalyse : ' + name)
    return path.read_bytes()


def write_new(path, data):
    with path.open('xb') as out:
        out.write(data)


def load_ca(authority, fixture):
    ca_raw = read_file(authority, 'ca.der')
    if ca_raw != read_file(fixture, 'ca.der'):
        raise ValueError('CA incohérente')
    ca = x509.load_der_x509_certificate(ca_raw)
    key = serialization.load_der_private_key(read_file(authority, 'ca-key.der'), None)
    if not isinstance(key, rsa.RSAPrivateKey) or key.public_key().public_numbers() != ca.public_key().public_numbers():
        raise ValueError('Clé CA incohérente')
    if ca.subject != ca.issuer or not ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca or not ca.extensions.get_extension_for_class(x509.KeyUsage).value.crl_sign:
        raise ValueError('CA non autorisée à signer des CRL')
    ca.public_key().verify(ca.signature, ca.tbs_certificate_bytes, padding.PKCS1v15(), ca.signature_hash_algorithm)
    return ca, key


def cert_verified(fixture, name, ca):
    cert = x509.load_der_x509_certificate(read_file(fixture, name + '.der'))
    if cert.issuer != ca.subject:
        raise ValueError('Émetteur incorrect')
    ca.public_key().verify(cert.signature, cert.tbs_certificate_bytes, padding.PKCS1v15(), cert.signature_hash_algorithm)
    return cert


def main():
    parser = argparse.ArgumentParser(description='Artéfacts de laboratoire hors ligne')
    parser.add_argument('--authority', required=True)
    parser.add_argument('--fixture', required=True)
    parser.add_argument('--output', required=True, help='Répertoire existant à DACL protégée')
    sub = parser.add_subparsers(dest='command', required=True)
    sub.add_parser('pfx')
    crlp = sub.add_parser('crl')
    crlp.add_argument('--client', choices=['A', 'B'], required=True)
    crlp.add_argument('--hours', type=int, default=2, choices=range(1, 25))
    polp = sub.add_parser('policy')
    polp.add_argument('--hours', type=int, default=2, choices=range(1, 25))
    args = parser.parse_args()
    authority, fixture, output = map(protected, (args.authority, args.fixture, args.output))
    ca, cakey = load_ca(authority, fixture)
    now = dt.datetime.now(dt.timezone.utc)
    if not ca.not_valid_before_utc <= now < ca.not_valid_after_utc:
        raise ValueError('CA expirée ou non encore valide')
    if args.command == 'pfx':
        for name in ('clientA', 'clientB', 'server'):
            cert = cert_verified(fixture, name, ca)
            key = serialization.load_der_private_key(read_file(fixture, name + '.key.der'), None)
            if key.public_key().public_numbers() != cert.public_key().public_numbers():
                raise ValueError('Clé incorrecte : ' + name)
            password = secrets.token_urlsafe(32).encode('ascii')
            data = pkcs12.serialize_key_and_certificates(name.encode(), key, cert, [ca], serialization.BestAvailableEncryption(password))
            pfx_path, pwd_path = output / (name + '.pfx'), output / (name + '.password.txt')
            if pfx_path.exists() or pwd_path.exists():
                raise FileExistsError('Sortie existante : ' + name)
            write_new(pwd_path, password)
            try:
                write_new(pfx_path, data)
            except Exception:
                pwd_path.unlink()
                raise
            print('PFX', pfx_path, 'mot de passe dans fichier protégé')
    elif args.command == 'crl':
        cert = cert_verified(fixture, 'client' + args.client, ca)
        original = x509.load_der_x509_crl(read_file(fixture, 'ca.crl'))
        if original.issuer != ca.subject:
            raise ValueError('Émetteur CRL incorrect')
        ca.public_key().verify(original.signature, original.tbs_certlist_bytes, padding.PKCS1v15(), original.signature_hash_algorithm)
        if any(item.serial_number == cert.serial_number for item in original):
            raise ValueError('Certificat déjà révoqué')
        end = min(now + dt.timedelta(hours=args.hours), ca.not_valid_after_utc)
        if end <= now:
            raise ValueError('Période CRL invalide')
        number = original.extensions.get_extension_for_oid(ExtensionOID.CRL_NUMBER).value.crl_number
        builder = x509.CertificateRevocationListBuilder().issuer_name(ca.subject).last_update(now - dt.timedelta(minutes=1)).next_update(end).add_extension(x509.CRLNumber(number + 1), critical=False)
        for item in original:
            builder = builder.add_revoked_certificate(item)
        revoked = x509.RevokedCertificateBuilder().serial_number(cert.serial_number).revocation_date(now).build()
        data = builder.add_revoked_certificate(revoked).sign(cakey, hashes.SHA256()).public_bytes(serialization.Encoding.DER)
        path = output / ('ca-revoke-client' + args.client + '.crl')
        write_new(path, data)
        print('CRL', path, 'serial', format(cert.serial_number, 'X'), 'next_update', end.isoformat())
    else:
        raw = read_file(fixture, 'policy.json')
        public = ed25519.Ed25519PublicKey.from_public_bytes(read_file(fixture, 'public.bin'))
        public.verify(read_file(fixture, 'policy.sig'), raw)
        signer = serialization.load_der_private_key(read_file(fixture, 'policy-signing-private.der'), None)
        if not isinstance(signer, ed25519.Ed25519PrivateKey) or signer.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw) != read_file(fixture, 'public.bin'):
            raise ValueError('Signataire incohérent')
        policy = json.loads(raw)
        if policy.get('lab_only') is not True or policy.get('version') != 2 or policy.get('organization_id') != 'lab-org' or policy.get('revision') != 1:
            raise ValueError('Politique de base incorrecte')
        ends = [ca.not_valid_after_utc] + [cert_verified(fixture, 'client' + n, ca).not_valid_after_utc for n in ('A', 'B')]
        end = min(now + dt.timedelta(hours=args.hours), *ends)
        if end <= now + dt.timedelta(minutes=1):
            raise ValueError('Identités trop proches de leur expiration')
        policy.update(revision=2, issued_at=int(now.timestamp()) - 60, expires_at=int(end.timestamp()))
        result = json.dumps(policy, separators=(',', ':')).encode('utf-8')
        dest, sig = output / 'policy-rev-2.json', output / 'policy-rev-2.sig'
        if dest.exists() or sig.exists():
            raise FileExistsError('Révision déjà présente')
        write_new(dest, result)
        try:
            write_new(sig, signer.sign(result))
        except Exception:
            dest.unlink()
            raise
        print('POLICY', dest, 'expires', end.isoformat())


if __name__ == '__main__':
    main()
