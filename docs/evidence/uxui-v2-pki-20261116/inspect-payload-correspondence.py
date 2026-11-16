import hashlib,json,sys,xml.etree.ElementTree as ET
from pathlib import Path
edition=sys.argv[1]
root=Path.cwd()
scratch=root/'.codex/uxui-v2-20261116'
build=root/('.codex/builds/server-uxui-v2-final-20261116' if edition=='server' else '.codex/builds/client-uxui-v2-20261116')
authoring=root/('server/production-edition/msi/Package.wxs' if edition=='server' else 'windows/msi/production-client/Package.wxs')
ns={'w':'http://wixtoolset.org/schemas/v4/wxs'}
expected={}
for source in (build/'Payload.wxs',authoring):
    for entry in ET.parse(source).findall('.//w:File',ns):
        path=entry.get('Source','').replace('$(var.PayloadDir)',str(build/'payload')).replace('\\','/')
        if entry.get('Id') and path:
            expected[entry.get('Id')]=Path(path)
inspection=json.loads((scratch/f'{edition}-msi-inspection.json').read_text(encoding='utf-8-sig'))
missing=[];mismatches=[];checked=[]
def digest(path):
    h=hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda:stream.read(1024*1024),b''):h.update(block)
    return h.hexdigest()
for file in inspection['files']:
    identifier=file['id'];extracted=scratch/f'{edition}-extract/File'/identifier
    original=expected.get(identifier)
    if original is None or not original.is_file() or not extracted.is_file():
        missing.append({'id':identifier,'file':file['name']});continue
    original_hash=digest(original);actual_hash=digest(extracted)
    if original_hash!=actual_hash:mismatches.append(identifier)
    checked.append({'id':identifier,'path':original.relative_to(build/'payload').as_posix(),'sha256':actual_hash,'bytes':extracted.stat().st_size})
report={'schema':'kermaria-msi-extracted-payload-correspondence-v1','edition':edition,'msiSha256':inspection['sha256'],'sourceCommit':'f0926f2c264ecf64afe0f1780e5c4610382d8666','filesChecked':len(checked),'fileTableCount':len(inspection['files']),'missing':missing,'mismatches':mismatches,'files':checked,'staticInspectionOnly':True,'installationPerformed':False,'testsPerformed':False}
(scratch/f'{edition}-payload-correspondence.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
print(json.dumps({k:v for k,v in report.items() if k!='files'}))
sys.exit(1 if missing or mismatches else 0)
