"""Prépare une politique candidate signée à partir de deux certificats approuvés.

Les clés de politique et de journal restent dans un répertoire privé distinct.
Aucune CA n'est créée et aucune primitive cryptographique n'est réimplémentée.
"""
import argparse
import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

p = argparse.ArgumentParser()
p.add_argument('--organization', required=True)
p.add_argument('--hub', required=True)
p.add_argument('--client-one', type=Path, required=True)
p.add_argument('--client-two', type=Path)
p.add_argument('--private-directory', type=Path, required=True)
p.add_argument('--public-directory', type=Path, required=True)
p.add_argument('--revision', type=int, default=1)
p.add_argument('--hours', type=int, default=24)
p.add_argument('--reuse-existing-key', action='store_true')
p.add_argument('--expected-public-key-sha256')
p.add_argument('--certificate-identity', choices=['kermaria-uri', 'adcs-dns'], default='kermaria-uri')
p.add_argument('--issuer-certificate', type=Path)
p.add_argument('--expected-issuer-sha256')
p.add_argument('--client-one-dns-name')
p.add_argument('--client-two-dns-name')
args = p.parse_args()
for value in (args.organization, args.hub):
    if not value or len(value) > 64 or any(not(c.isascii() and (c.isalnum() or c in '-_')) for c in value):
        raise ValueError('Identifiant invalide')
if not 1 <= args.hours <= 168 or args.revision < 1:
    raise ValueError('Durée ou révision invalide')
private = args.private_directory.resolve(strict=True)
public = args.public_directory.resolve()
if public == private or private in public.parents or public in private.parents or public.exists():
    raise ValueError('Sorties privée et publique distinctes et sortie publique neuve requises')
key_file = private / 'vpn-policy-private.bin'
journal = private / 'vpn-journal-key.bin'
if not args.reuse_existing_key and (key_file.exists() or journal.exists()):
    raise ValueError('Clés présentes ; aucune substitution')
paths = [args.client_one] + ([args.client_two] if args.client_two else [])
certs = [x509.load_der_x509_certificate(path.read_bytes()) for path in paths]
if len({c.fingerprint(hashes.SHA256()) for c in certs}) != len(certs):
    raise ValueError('Identités clientes confondues')
if args.certificate_identity == 'adcs-dns':
    if not args.issuer_certificate or not args.expected_issuer_sha256 or not args.client_one_dns_name or (len(certs) == 2 and not args.client_two_dns_name):
        raise ValueError('Émetteur épinglé et noms DNS explicites requis')
    issuer = x509.load_der_x509_certificate(args.issuer_certificate.read_bytes())
    if issuer.fingerprint(hashes.SHA256()).hex() != args.expected_issuer_sha256.lower() or not issuer.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
        raise ValueError('Autorité AD CS différente')
    for certificate, expected_name in zip(certs, [args.client_one_dns_name, args.client_two_dns_name]):
        certificate.verify_directly_issued_by(issuer)
        sans = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        names = sans.get_values_for_type(x509.DNSName)
        usages = certificate.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        if len(sans) != 1 or len(names) != 1 or names[0].lower() != expected_name.lower() or list(usages) != [x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH]:
            raise ValueError('Identité DNS AD CS ou usage client incorrect')
else:
    for certificate in certs:
        uris = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.UniformResourceIdentifier)
        prefix = f'urn:kermaria:update:PREPRODUCTION_CANDIDATE:{args.organization}:'
        if len(uris) != 1 or not uris[0].startswith(prefix):
            raise ValueError('Identité cliente non approuvée pour cette organisation candidate')
now = int(datetime.now(timezone.utc).timestamp())
expires = min(now + args.hours*3600, *(int(c.not_valid_after_utc.timestamp()) for c in certs))
if expires <= now:
    raise ValueError('Identité expirée')
if args.reuse_existing_key:
    seed = key_file.read_bytes()
    if len(seed) != 32 or len(journal.read_bytes()) != 32 or not args.expected_public_key_sha256:
        raise ValueError('Clés existantes et épingle explicite requises')
    key = Ed25519PrivateKey.from_private_bytes(seed)
    actual = hashlib.sha256(key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).hexdigest()
    if actual != args.expected_public_key_sha256.lower():
        raise ValueError('Clé existante différente de l’autorité approuvée')
else:
    key = Ed25519PrivateKey.generate()
    with key_file.open('xb') as output:
        output.write(key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()))
    with journal.open('xb') as output:
        output.write(os.urandom(32))
public.mkdir()
policy = dict(version=2, lab_only=False, organization_id=args.organization, revision=args.revision,
              issued_at=now, expires_at=expires, revoked_subjects=[], max_sessions=len(certs), queue_capacity=8,
              bindings=[dict(certificate_der=list(c.public_bytes(serialization.Encoding.DER)), organization_id=args.organization,
                             hub_id=args.hub, port_id=i+1, vlan_id=10, source_mac=[2,19,0,0,0,i+1]) for i,c in enumerate(certs)],
              rules=[dict(organization_id=args.organization,hub_id=args.hub,from_port=i+1,to_port=j+1)
                     for i in range(len(certs)) for j in range(len(certs)) if i != j])
payload = json.dumps(policy, separators=(',',':')).encode()
(public/'policy.json').write_bytes(payload)
(public/'policy.sig').write_bytes(key.sign(payload))
(public/'policy-public.bin').write_bytes(key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw))
if not args.reuse_existing_key:
    (public/'policy-state').write_bytes(b'')
print(json.dumps(dict(scope='PREPRODUCTION_CANDIDATE',organization=args.organization,revision=args.revision,
                      public_key_sha256=hashlib.sha256((public/'policy-public.bin').read_bytes()).hexdigest(),
                      expires_at=expires, private_material_in_public_output=False)))
