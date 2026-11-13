"""Vérification hors ligne des preuves, sans démarrer le VPN ni réécrire les journaux."""
import hashlib,json
from pathlib import Path
from datetime import datetime
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
ROOT=Path(__file__).resolve().parents[2]
EVIDENCE=ROOT/'lab/evidence/rc1-rust-speed8-20261113'
def read(name): return json.loads((EVIDENCE/name).read_text(encoding='utf-8-sig'))
public=(EVIDENCE/'policies/policy.ed25519.pub').read_bytes()
key=Ed25519PublicKey.from_public_bytes(public)
for name in ['initial','revoked']:
    raw=(EVIDENCE/f'policies/{name}.json').read_bytes()
    key.verify((EVIDENCE/f'policies/{name}.sig').read_bytes(),raw)
initial=json.loads((EVIDENCE/'policies/initial.json').read_bytes())
revoked=json.loads((EVIDENCE/'policies/revoked.json').read_bytes())
assert (initial['revision'],revoked['revision'])==(1,2)
assert revoked['revoked_subjects']==['f2bbbd5b73e5d6ce53411ac313b0f373fd34187bc91b0d94b19ce5f76668dcd0']
ca=x509.load_der_x509_certificate((EVIDENCE/'policies/ca.der').read_bytes())
assert hashlib.sha256(ca.public_bytes(Encoding.DER)).hexdigest()=='feb7efcd197400543841fcad35aecd4e115bc6ebcd2d0098531713a2eca74319'
for binding in initial['bindings']:
    x509.load_der_x509_certificate(bytes(binding['certificate_der'])).verify_directly_issued_by(ca)
for name in ['base','delta']:
    crl=x509.load_der_x509_crl((EVIDENCE/f'policies/{name}.crl').read_bytes())
    assert crl.is_signature_valid(ca.public_key())
    capture_time=datetime.fromisoformat(read('revocation-publication.json')['publishedAt'])
    assert crl.last_update_utc<=capture_time<crl.next_update_utc
for trust in read('public-trust.json'):
    assert trust['privateKeyExported'] is False and trust['exportPolicy']=='None'
for path in ['final-traffic-client-a6.json','final-traffic-controller-a6.json']:
    traffic=read(path);assert traffic['pingExit']==traffic['probeExit']==0
    events=[json.loads(x) for x in traffic['probe']]
    tcp=next(x for x in events if x['event']=='tcp_pass');assert tcp['data']['bytesEachWay']==32768 and len(tcp['data']['sha256'])==64
    when=datetime.fromisoformat(tcp['utc']).timestamp();assert initial['issued_at']<=when<initial['expires_at']
    udp=next(x for x in events if x['event']=='udp_functional');assert udp['data']['sent']==udp['data']['received']==8
for phase,status in [('prepare',201),('confirm',200)]:
    web=read(f'web-native/web-{phase}.json');assert not web['errors']
    assert any(x['status']==status and x['url'].endswith('/port-changes'+('/confirm' if phase=='confirm' else '')) for x in web['requests'])
assert read('web-native/web-confirm.json')['engine']['sessions']==[]
assert read('revoked-data-and-management.json')['desiredUseVpn'] is True
assert read('revoked-data-and-management.json')['lastObservation']['observedAt']>read('revocation-publication.json')['publishedAt']
assert read('revoked-reconnect-refused.json')['reconnectExit']==1
assert read('revoked-reconnect-after-restart.json')['exit']==1
assert read('revoked-reconnect-after-restart.json')['vpnAddressCount']==0
assert read('policy-persistence.json')['antiReplayJournalUnchanged'] is True
assert read('revocation-persisted-after-restart.json')['base']['revision']==2
capture=read('capture.json');assert hashlib.sha256((EVIDENCE/'rc1-quic.pcapng').read_bytes()).hexdigest().upper()==capture['sha256']
assert read('native-permissions.json')['anonymous']==401 and read('native-permissions.json')['auditor']==403 and read('native-permissions.json')['wrongOrganization']==403
rollback=read('rollback-final.json');assert rollback['controller']['binaryHashFailures']==0
assert rollback['controller']['hostAddressCount']==rollback['controller']['hostAdapterCount']==rollback['controller']['udpListenerCount']==0
assert rollback['client']['vpnAddressCount']==rollback['client']['defaultRoutes']==0 and rollback['client']['vpnRoutes']==[]
assert read('wpf-interactive-session-check.json')['quserExit']==1
for acl in read('staging-acl-native-test.json'):
    assert set(acl['allowedSids'])<=set(['S-1-5-18','S-1-5-32-544'])
assert read('runtime-tokens-rotated.json')['runtimeTokensRotatedWhileStopped'] is True
manifest=read('binary-manifest.json');delivery=Path(manifest['deliveryDirectory']).resolve()
assert hashlib.sha256((delivery/'kvp-server-lab.exe').read_bytes()).hexdigest().upper()==manifest['verifiedRustSha256']
assert hashlib.sha256((delivery/'api/Kermaria.ControlApi.dll').read_bytes()).hexdigest().upper()==manifest['verifiedApiSha256']
for item in manifest['files']:
    target=(delivery/item['path']).resolve();assert target.is_relative_to(delivery)
    assert hashlib.sha256(target.read_bytes()).hexdigest()==item['sha256']
result=dict(mode='LAB_ONLY' ,integratedRustServiceTraffic='PASS',signedPolicyRevocation='PASS',rollback='PASS',overall='PARTIAL',limits=['WPF non exerce dans cette campagne: aucune session Windows ouverte','Edition MAC/ACL: contrats verifies, mutation native distincte non qualifiee','Machine vierge: procedure preparee, parcours non qualifie'])
(EVIDENCE/'verification.json').write_text(json.dumps(result,indent=2,ensure_ascii=False),encoding='utf-8')
print(json.dumps(result,ensure_ascii=False))
