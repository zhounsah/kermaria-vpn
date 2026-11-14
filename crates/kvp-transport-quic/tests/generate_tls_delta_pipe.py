# Emit length-prefixed test material to stdout; private keys remain in process pipes/memory only.
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from datetime import datetime, timedelta, timezone
import struct, sys
now=datetime.now(timezone.utc)
k=ec.generate_private_key(ec.SECP256R1()); sk=ec.generate_private_key(ec.SECP256R1()); ck=ec.generate_private_key(ec.SECP256R1())
name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'KVP TLS fixture root')])
root=(x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k.public_key()).serial_number(100).not_valid_before(now-timedelta(days=1)).not_valid_after(now+timedelta(days=30)).add_extension(x509.BasicConstraints(ca=True,path_length=None),True).add_extension(x509.KeyUsage(False,False,False,False,False,True,True,False,False),True).add_extension(x509.SubjectKeyIdentifier.from_public_key(k.public_key()),False).sign(k,hashes.SHA256()))
def issue(key,cn,serial,eku):
 b=x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,cn)])).issuer_name(name).public_key(key.public_key()).serial_number(serial).not_valid_before(now-timedelta(days=1)).not_valid_after(now+timedelta(days=5)).add_extension(x509.BasicConstraints(ca=False,path_length=None),True).add_extension(x509.ExtendedKeyUsage([eku]),False).add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]),False).add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(k.public_key()),False)
 return b.sign(k,hashes.SHA256())
server=issue(sk,'localhost',10,ExtendedKeyUsageOID.SERVER_AUTH); client=issue(ck,'client',42,ExtendedKeyUsageOID.CLIENT_AUTH)
dp=x509.DistributionPoint(full_name=[x509.UniformResourceIdentifier('http://127.0.0.1:9/delta.crl')],relative_name=None,reasons=None,crl_issuer=None)
def crl(delta=False,revoked=False,expired=False):
 b=x509.CertificateRevocationListBuilder().issuer_name(name).last_update(now-timedelta(days=3 if expired else 1)).next_update(now-timedelta(days=2) if expired else now+timedelta(days=2)).add_extension(x509.CRLNumber(2 if delta else 1),False).add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(k.public_key()),False)
 if delta: b=b.add_extension(x509.DeltaCRLIndicator(1),True)
 else: b=b.add_extension(x509.FreshestCRL([dp]),False)
 if revoked: b=b.add_revoked_certificate(x509.RevokedCertificateBuilder().serial_number(42).revocation_date(now-timedelta(hours=1)).build())
 return b.sign(k,hashes.SHA256()).public_bytes(serialization.Encoding.DER)
def cert(x): return x.public_bytes(serialization.Encoding.DER)
def priv(x): return x.private_bytes(serialization.Encoding.DER,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())
for x in [cert(root),cert(server),priv(sk),cert(client),priv(ck),crl(),crl(delta=True),crl(delta=True,revoked=True),crl(delta=True,expired=True)]:
 sys.stdout.buffer.write(struct.pack('>I',len(x))+x)
