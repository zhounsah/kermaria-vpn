"""LAB_ONLY: prepare a distinct policy signer, never a TLS identity or CA."""
import json, secrets, time, hashlib
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
root=Path(__file__).resolve().parents[2]
private=root/'.codex/private-rc1'
output=root/'.codex/rc1-payload'
if (output/'policy.json').exists():
    raise SystemExit('Politique initiale deja presente: ne pas reemettre la meme revision; utiliser le signataire de changement.')
keypath=private/'policy-signing-private.der'
if keypath.exists():
    key=serialization.load_der_private_key(keypath.read_bytes(),None)
else:
    key=Ed25519PrivateKey.generate()
    with keypath.open('xb') as f:
        f.write(key.private_bytes(serialization.Encoding.DER,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
assert isinstance(key,Ed25519PrivateKey)
output.mkdir(exist_ok=True)
(output/'policy-public.bin').write_bytes(key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw))
now=int(time.time())
bindings=[]
for role,port,mac in [('Controller',800,[2,136,0,0,0,1]),('Client',801,[2,136,0,0,0,2])]:
    cert=(private/(role+'.der')).read_bytes()
    bindings.append(dict(certificate_der=list(cert),organization_id='org-lab',hub_id='speed8-l3',port_id=port,vlan_id=88,source_mac=mac))
policy=dict(version=2,lab_only=True,organization_id='org-lab',revision=1,issued_at=now-60,expires_at=now+3300,max_sessions=4,queue_capacity=128,bindings=bindings,rules=[dict(organization_id='org-lab',hub_id='speed8-l3',from_port=a,to_port=b) for a,b in [(800,801),(801,800)]],revoked_subjects=[])
raw=json.dumps(policy,separators=(',',':')).encode()
(output/'policy.json').write_bytes(raw)
(output/'policy.sig').write_bytes(key.sign(raw))
for name in ['policy-journal-key.bin','signer-journal-key.bin']:
    p=private/name
    if not p.exists(): p.write_bytes(secrets.token_bytes(32))
(output/'journal-key.bin').write_bytes((private/'policy-journal-key.bin').read_bytes())
for src,dest in [('Controller.der','server.der'),('Client.der','client.der'),('ca.der','ca.der'),('Controller-base.crl','client.crl')]:
    (output/dest).write_bytes((private/src).read_bytes())
(output/'listeners.json').write_text(json.dumps(dict(schema_version=1,revision=1,listeners=[dict(id='speed8-quic',enabled=True,type='quic_udp',bind='198.18.10.1',port=4438,certificate_ref='configured')])),encoding='utf-8')
print(json.dumps(dict(mode='LAB_ONLY',policySha256=hashlib.sha256(raw).hexdigest(),expiresAt=policy['expires_at'],tlsPrivateKeyExported=False)))
