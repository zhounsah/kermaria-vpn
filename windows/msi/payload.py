"""Génère des composants stables par chemin, sans inclure le pilote."""
import hashlib
import pathlib
import sys
import xml.etree.ElementTree as ET

root = pathlib.Path(sys.argv[1]).resolve()
ns = 'http://wixtoolset.org/schemas/v4/wxs'
ET.register_namespace('', ns)
def tag(name): return f'{{{ns}}}{name}'
def ident(text): return 'I' + hashlib.sha256(text.encode('utf-8')).hexdigest()[:30]
wix = ET.Element(tag('Wix'))
fragment = ET.SubElement(wix, tag('Fragment'))
group = ET.SubElement(fragment, tag('ComponentGroup'), Id='Payload')
for folder, directory in [('agent', 'AGENTDIR'), ('cli', 'CLIDIR'), ('wpf', 'WPFDIR')]:
    for file in sorted((root / folder).rglob('*')):
        if not file.is_file() or (folder == 'agent' and file.name == 'Kermaria.Agent.exe'):
            continue
        relative = file.relative_to(root / folder)
        if len(relative.parts) != 1:
            raise SystemExit(f'Sous-répertoire non pris en charge : {relative}')
        cid = ident(folder + '/' + relative.as_posix())
        component = ET.SubElement(group, tag('Component'), Id=cid, Directory=directory, Guid='*')
        ET.SubElement(component, tag('File'), Id=ident('file/' + folder + '/' + relative.as_posix()), Source=str(file), KeyPath='yes')
ET.ElementTree(wix).write(root / 'Payload.wxs', encoding='utf-8', xml_declaration=True)
