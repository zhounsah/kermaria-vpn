from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
out=Path(sys.argv[1]); out.mkdir(parents=True, exist_ok=True)
now=datetime.now(timezone.utc)
key=ec.generate_private_key(ec.SECP256R1()); peerkey=ec.generate_private_key(ec.SECP256R1())
name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'KVP ephemeral fixture root')])
dp=x509.DistributionPoint(full_name=[x509.UniformResourceIdentifier('http://127.0.0.1:9/kvp-fixture-delta.crl')],relative_name=None,reasons=None,crl_issuer=None)
root=(x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(1).not_valid_before(now-timedelta(days=1)).not_valid_after(now+timedelta(days=30)).add_extension(x509.BasicConstraints(ca=True,path_length=None),True).add_extension(x509.KeyUsage(False,False,False,False,False,True,True,False,False),True).add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()),False).sign(key,hashes.SHA256()))
leaf=(x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'fixture client')])).issuer_name(name).public_key(peerkey.public_key()).serial_number(42).not_valid_before(now-timedelta(days=1)).not_valid_after(now+timedelta(days=5)).add_extension(x509.BasicConstraints(ca=False,path_length=None),True).add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),False).add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()),False).sign(key,hashes.SHA256()))
leaf_freshest=(x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'fixture client with freshest')])).issuer_name(name).public_key(peerkey.public_key()).serial_number(43).not_valid_before(now-timedelta(days=1)).not_valid_after(now+timedelta(days=5)).add_extension(x509.BasicConstraints(ca=False,path_length=None),True).add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),False).add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()),False).add_extension(x509.FreshestCRL([dp]),False).sign(key,hashes.SHA256()))
def crl(number,delta=False,revoked=False,expired=False,freshest=True):
 b=x509.CertificateRevocationListBuilder().issuer_name(name).last_update(now-timedelta(days=3 if expired else 1)).next_update(now-timedelta(days=2) if expired else now+timedelta(days=2)).add_extension(x509.CRLNumber(number),False).add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()),False)
 if delta: b=b.add_extension(x509.DeltaCRLIndicator(1),True)
 if freshest and not delta: b=b.add_extension(x509.FreshestCRL([dp]),False)
 if revoked: b=b.add_revoked_certificate(x509.RevokedCertificateBuilder().serial_number(42).revocation_date(now-timedelta(hours=1)).build())
 return b.sign(key,hashes.SHA256())
for filename,obj in [('root.der',root),('leaf.der',leaf),('base.der',crl(1)),('base-only.der',crl(1,freshest=False)),('base-revoked.der',crl(1,revoked=True,freshest=False)),('delta.der',crl(2,delta=True)),('delta-revoked.der',crl(2,delta=True,revoked=True)),('delta-expired.der',crl(2,delta=True,expired=True))]: (out/filename).write_bytes(obj.public_bytes(serialization.Encoding.DER))
print('Generated public DER only; private keys remained in process memory.')
wrong_key=ec.generate_private_key(ec.SECP256R1())
wrong_name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'Other fixture root')])
wrong=(x509.CertificateBuilder().subject_name(wrong_name).issuer_name(wrong_name).public_key(wrong_key.public_key()).serial_number(2).not_valid_before(now-timedelta(days=1)).not_valid_after(now+timedelta(days=30)).add_extension(x509.BasicConstraints(ca=True,path_length=None),True).sign(wrong_key,hashes.SHA256()))
(out/'wrong-root.der').write_bytes(wrong.public_bytes(serialization.Encoding.DER))
(out/'base-expired.der').write_bytes(crl(1,expired=True,freshest=False).public_bytes(serialization.Encoding.DER))
(out/'leaf-freshest.der').write_bytes(leaf_freshest.public_bytes(serialization.Encoding.DER))
bad=bytearray((out/'base-only.der').read_bytes()); bad[-1] ^= 1
(out/'base-bad-signature.der').write_bytes(bad)
