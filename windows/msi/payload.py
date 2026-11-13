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
for folder, directory in [('agent', 'AGENTDIR'), ('cli', 'CLIDIR'), ('wpf', 'WPFDIR'), ('updater', 'UPDATERDIR')]:
    directory_ref = ET.SubElement(fragment, tag('DirectoryRef'), Id=directory)
    directories = {'.': (directory, directory_ref)}
    seen = set()
    for file in sorted((root / folder).rglob('*')):
        if not file.is_file() or (folder == 'agent' and file == root / folder / 'Kermaria.Agent.exe') or (folder == 'updater' and file == root / folder / 'Kermaria.Update.Service.exe'):
            continue
        relative = file.relative_to(root / folder)
        key = relative.as_posix().casefold()
        if key in seen:
            raise SystemExit(f'Collision de nom Windows : {relative}')
        seen.add(key)
        current = pathlib.PurePosixPath('.')
        for part in relative.parts[:-1]:
            parent = current.as_posix()
            current /= part
            name = current.as_posix()
            if name not in directories:
                did = ident('dir/' + folder + '/' + name.casefold())
                element = ET.SubElement(directories[parent][1], tag('Directory'), Id=did, Name=part)
                directories[name] = (did, element)
        cid = ident(folder + '/' + relative.as_posix())
        parent_dir = pathlib.PurePosixPath(*relative.parts[:-1]).as_posix()
        component = ET.SubElement(group, tag('Component'), Id=cid, Directory=directories[parent_dir][0], Guid='*')
        ET.SubElement(component, tag('File'), Id=ident('file/' + folder + '/' + relative.as_posix()), Source=str(file), KeyPath='yes')
ET.ElementTree(wix).write(root / 'Payload.wxs', encoding='utf-8', xml_declaration=True)
