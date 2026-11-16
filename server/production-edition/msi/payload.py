"""Author MSI file components from the explicitly supplied signed server bundle."""
from pathlib import Path
import sys, uuid, xml.etree.ElementTree as E
root=Path(sys.argv[1]).resolve(strict=True)
n='http://wixtoolset.org/schemas/v4/wxs';E.register_namespace('',n)
q=lambda s:'{'+n+'}'+s
w=E.Element(q('Wix'));fragment=E.SubElement(w,q('Fragment'))
base=E.SubElement(fragment,q('DirectoryRef'),{'Id':'SERVERFOLDER'})
group=E.SubElement(fragment,q('ComponentGroup'),{'Id':'ServerPayload'})
dirs={'.':base}
for path in sorted(root.rglob('*')):
 if path.is_symlink() or path.is_junction():raise SystemExit('Redirected payload refused')
 if not path.is_file():continue
 relative=path.relative_to(root).as_posix()
 if relative in ('api/Kermaria.ControlApi.exe','setup/Kermaria.Server.Setup.exe'):continue
 if path.suffix.lower() in {'.key','.pfx','.p12','.pem'}:raise SystemExit('Secret payload refused')
 parent=path.parent.relative_to(root).as_posix()
 current=base;parts=[]
 for part in path.parent.relative_to(root).parts:
  parts.append(part);key='/'.join(parts)
  if key in ('api','setup'):
   if key not in dirs:dirs[key]=E.SubElement(fragment,q('DirectoryRef'),{'Id':'SERVERAPIFOLDER' if key=='api' else 'SERVERSETUPFOLDER'})
  elif key not in dirs:dirs[key]=E.SubElement(current,q('Directory'),{'Id':'D'+uuid.uuid5(uuid.NAMESPACE_URL,'kermaria-server-dir/'+key).hex,'Name':part})
  current=dirs[key]
 identity=uuid.uuid5(uuid.NAMESPACE_URL,'kermaria-server-msi/'+relative)
 component=E.SubElement(current,q('Component'),{'Id':'C'+identity.hex,'Guid':str(identity).upper()})
 E.SubElement(component,q('File'),{'Id':'F'+identity.hex,'Source':str(path),'KeyPath':'yes'})
 E.SubElement(group,q('ComponentRef'),{'Id':'C'+identity.hex})
E.ElementTree(w).write(sys.argv[2],encoding='utf-8',xml_declaration=True)
