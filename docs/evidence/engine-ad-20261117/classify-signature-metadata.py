import importlib.util,json,struct
from pathlib import Path
spec=importlib.util.spec_from_file_location('audit','shared/packaging/audit_commercial_payload.py')
audit=importlib.util.module_from_spec(spec);spec.loader.exec_module(audit)
root=Path('.codex/builds/server-engine-ad-20261117/payload')
report=json.loads(Path('.codex/engine-setup-ad-20261116/server-neutrality-audit.json').read_text(encoding='utf-8'))
results=[]
for item in report['findings']:
    path=root/item['path'];data=path.read_bytes();pattern=audit.REGEX[item['rule']]
    matches=[]
    for text,scale,offset in [(data.decode('latin1'),1,0),(data.decode('utf-16-le',errors='ignore'),2,0),(data[1:].decode('utf-16-le',errors='ignore'),2,1)]:
        matches.extend((m.start()*scale+offset,m.end()*scale+offset) for m in pattern.finditer(text))
    region=None
    if data[:2]==b'MZ':
        pe=struct.unpack_from('<I',data,0x3c)[0];optional=pe+24;magic=struct.unpack_from('<H',data,optional)[0]
        directory=optional+(112 if magic==0x20b else 96)+4*8
        start,size=struct.unpack_from('<II',data,directory);region=(start,start+size)
    classification='detached-cms-signature' if path.suffix=='.p7s' else 'authenticode-certificate-table' if region and all(region[0]<=a and b<=region[1] for a,b in matches) else 'application-content-or-unclassified'
    results.append({**item,'occurrences':len(matches),'classification':classification})
output={'schema':'kermaria-signature-metadata-classification-v1','rawKnownValueGate':report['knownValueGate'],'findingCount':len(results),'allDetectedReferencesConfinedToSignatureMetadata':all(x['classification']!='application-content-or-unclassified' for x in results),'findings':results,'limitations':['The distributed signatures still contain internal PKI identifiers.','No claim of neutral public commercial signing.','No changes to payload bytes or signatures.']}
Path('.codex/engine-setup-ad-20261116/server-signature-metadata-classification.json').write_text(json.dumps(output,indent=2)+'\n',encoding='utf-8')
print(json.dumps({k:v for k,v in output.items() if k!='findings'}))
