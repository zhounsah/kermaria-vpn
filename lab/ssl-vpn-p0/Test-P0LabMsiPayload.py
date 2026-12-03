"""Read-only LAB extraction comparison; cryptographic provenance is checked separately."""
import argparse
import hashlib
import json
import re
from pathlib import Path, PurePosixPath
import xml.etree.ElementTree as ET

VERSIONS = ('1.0.17', '1.0.19')
ID = re.compile(r'^[A-Za-z_][A-Za-z0-9_.]*$')
HASH = re.compile(r'^[A-Fa-f0-9]{64}$')
PACKAGE_IDS = {
    'HostExe': 'host/Kermaria.ServiceHost.exe',
    'ServiceExe': 'service/Kermaria.Agent.exe',
    'UpdateExe': 'updater/Kermaria.Update.Service.exe',
}


def fail(message):
    raise ValueError(message)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            fail('Duplicate manifest property')
        result[key] = value
    return result


def safe_relative(value):
    if not isinstance(value, str) or not value or '\\' in value:
        fail('Invalid payload path')
    parts = value.split('/')
    if any(not p or p in ('.', '..') or p.endswith(('.', ' ')) or
           any(ord(c) < 32 or c in '<>:"|?*' for c in p) for p in parts):
        fail('Invalid payload path')
    return PurePosixPath(*parts).as_posix()


def safe_id(value):
    if not isinstance(value, str) or not ID.fullmatch(value):
        fail('Invalid MSI file ID')
    return value


def require_plain(path, directory=False):
    info = path.lstat()
    if path.is_symlink() or getattr(info, 'st_file_attributes', 0) & 0x400:
        fail('Redirected input refused')
    if directory and not path.is_dir() or not directory and not path.is_file():
        fail('Unexpected input type')


def local_file(base, relative):
    current = base
    for part in PurePosixPath(relative).parts[:-1]:
        current = current / part
        require_plain(current, directory=True)
    current = current / PurePosixPath(relative).name
    require_plain(current)
    return current


def local_name(node):
    return node.tag.rsplit('}', 1)[-1]


def insert(mapping, paths, ident, relative):
    ident, relative = safe_id(ident), safe_relative(relative)
    if ident.casefold() in (key.casefold() for key in mapping) or relative.casefold() in paths:
        fail('Duplicate MSI file ID or payload path')
    mapping[ident] = relative
    paths.add(relative.casefold())


def source_map(base, payload, package_name='Package.SSL-LAB.wxs'):
    mapping, paths = {}, set()
    for node in ET.parse(base / 'Payload.wxs').iter():
        if local_name(node) == 'File':
            source = Path(node.attrib['Source'])
            relative = safe_relative(source.relative_to(payload).as_posix())
            expected_id = 'I' + hashlib.sha256(('file/' + relative).casefold().encode('utf-8')).hexdigest()[:30]
            if node.attrib['Id'] != expected_id:
                fail('Generated file ID does not match payload path')
            insert(mapping, paths, node.attrib['Id'], relative)
    for node in ET.parse(base / package_name).iter():
        if local_name(node) == 'File' and 'Source' in node.attrib:
            source = node.attrib['Source']
            prefix = '$(var.PayloadDir)\\'
            if not source.startswith(prefix):
                fail('Unexpected package file source')
            relative = source[len(prefix):].replace('\\', '/')
            if PACKAGE_IDS.get(node.attrib['Id']) != relative:
                fail('Package file ID does not match payload path')
            insert(mapping, paths, node.attrib['Id'], relative)
    return mapping


def inspected_map(base):
    root = ET.parse(base / 'msi-inspection.wxs').getroot()
    directories = [node for node in root.iter() if local_name(node) == 'Directory' and node.get('Id') == 'INSTALLFOLDER']
    if len(directories) != 1:
        fail('MSI install directory is missing or ambiguous')
    mapping, paths = {}, set()
    def walk(node, parts):
        for child in node:
            kind = local_name(child)
            if kind == 'Directory':
                name = safe_relative(child.attrib['Name'])
                if '/' in name:
                    fail('Invalid MSI directory name')
                walk(child, parts + [name])
            elif kind == 'File':
                name = safe_relative(child.attrib['Name'])
                if '/' in name:
                    fail('Invalid MSI file name')
                insert(mapping, paths, child.attrib['Id'], '/'.join(parts + [name]))
            else:
                walk(child, parts)
    walk(directories[0], [])
    if sum(local_name(node) == 'File' for node in root.iter()) != len(mapping):
        fail('MSI file outside the install directory')
    return mapping


def verify(base, version, expected_scope='LAB_ONLY_NOT_PUBLISHED', package_name='Package.SSL-LAB.wxs'):
    if expected_scope not in ('LAB_ONLY_NOT_PUBLISHED', 'PROD_CANDIDATE') or package_name not in ('Package.SSL-LAB.wxs', 'Package.wxs'):
        fail('Unexpected verification contract')
    if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', version):
        fail('Invalid expected version')
    base = base.absolute()
    require_plain(base, directory=True)
    base = base.resolve(strict=True)
    payload = base / 'payload'
    extraction_parent = base / 'msi-inspection'
    extraction = extraction_parent / 'File'
    for path in (payload, extraction_parent, extraction):
        require_plain(path, directory=True)
    for name in ('manifest.json', 'Payload.wxs', package_name, 'msi-inspection.wxs'):
        require_plain(base / name)
    manifest = json.loads((base / 'manifest.json').read_text(encoding='utf-8-sig'), object_pairs_hook=unique_object)
    if manifest.get('scope') != expected_scope or manifest.get('product_version') != version:
        fail('Unexpected build scope or version')
    files = manifest.get('files')
    if not isinstance(files, list) or not files:
        fail('Invalid manifest files')
    expected, seen_paths = {}, set()
    for entry in files:
        if not isinstance(entry, dict): fail('Invalid manifest entry')
        relative = safe_relative(entry.get('path'))
        digest = entry.get('sha256')
        if relative.casefold() in seen_paths: fail('Duplicate manifest paths')
        if not isinstance(digest, str) or not HASH.fullmatch(digest): fail('Invalid manifest hash')
        expected[relative] = digest.upper()
        seen_paths.add(relative.casefold())
    mapping = source_map(base, payload, package_name)
    inspected = inspected_map(base)
    if mapping != inspected or set(mapping.values()) != set(expected):
        fail('MSI file IDs or installed payload paths differ')
    extracted, names = {}, set()
    for path in extraction.iterdir():
        require_plain(path)
        ident = safe_id(path.name)
        if ident.casefold() in names: fail('Duplicate extracted MSI ID')
        extracted[ident] = path
        names.add(ident.casefold())
    if set(mapping) != set(extracted):
        fail('Extracted MSI IDs differ')
    for ident, relative in mapping.items():
        source = local_file(payload, relative)
        for path in (source, extracted[ident]):
            digest = hashlib.sha256()
            with path.open('rb') as stream:
                for block in iter(lambda: stream.read(1024 * 1024), b''):
                    digest.update(block)
            if digest.hexdigest().upper() != expected[relative]:
                fail('Payload hash differs: ' + relative)
    return {'scope':'LAB_ONLY_STATIC' if expected_scope == 'LAB_ONLY_NOT_PUBLISHED' else 'STATIC_EXTRACTION_ONLY',
            'buildScope':expected_scope,'version':version,'manifestFiles':len(expected),
            'mappedIds':len(mapping),'extractedFiles':len(extracted),
            'missingIds':0,'unknownIds':0,'mismatches':0}


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--version', choices=VERSIONS, default='1.0.17',
                        help='expected LAB version; 1.0.19 must be explicitly selected')
    args = parser.parse_args()
    try:
        print(json.dumps(verify(args.directory, args.version)))
    except (OSError, ValueError, KeyError, TypeError, ET.ParseError, json.JSONDecodeError) as error:
        parser.exit(1, 'Payload comparison refused: ' + str(error) + '\n')


if __name__ == '__main__':
    main()
