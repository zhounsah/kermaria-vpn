"""Offline MSI/CAB checks and isolated file staging; NEVER installs a product.

This is not a Windows Installer major-upgrade or rollback qualification.
All writes and directory moves stay inside a new project-local workspace.
"""
import argparse
import ctypes
from ctypes import wintypes
import hashlib
import json
from pathlib import Path
import shutil


def sha(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest().upper()


class Database:
    def __init__(self, path):
        self.api = ctypes.WinDLL('msi', use_last_error=True)
        for name, types in {
            'MsiOpenDatabaseW': [wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.POINTER(wintypes.UINT)],
            'MsiDatabaseOpenViewW': [wintypes.UINT, wintypes.LPCWSTR, ctypes.POINTER(wintypes.UINT)],
            'MsiViewExecute': [wintypes.UINT, wintypes.UINT],
            'MsiViewFetch': [wintypes.UINT, ctypes.POINTER(wintypes.UINT)],
            'MsiRecordGetStringW': [wintypes.UINT, wintypes.UINT, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)],
            'MsiCloseHandle': [wintypes.UINT],
        }.items():
            getattr(self.api, name).argtypes = types
            getattr(self.api, name).restype = wintypes.UINT
        self.handle = wintypes.UINT()
        self.check(self.api.MsiOpenDatabaseW(str(path), None, ctypes.byref(self.handle)))

    @staticmethod
    def check(code):
        if code:
            raise RuntimeError(f'Windows Installer read-only API: {code}')

    def rows(self, table, *columns):
        query = 'SELECT ' + ', '.join(f'`{column}`' for column in columns) + f' FROM `{table}`'
        view = wintypes.UINT()
        self.check(self.api.MsiDatabaseOpenViewW(self.handle, query, ctypes.byref(view)))
        try:
            self.check(self.api.MsiViewExecute(view, 0))
            result = []
            while True:
                record = wintypes.UINT()
                code = self.api.MsiViewFetch(view, ctypes.byref(record))
                if code == 259:
                    return result
                self.check(code)
                try:
                    row = []
                    for index in range(1, len(columns) + 1):
                        size = wintypes.DWORD(16384)
                        value = ctypes.create_unicode_buffer(size.value)
                        self.check(self.api.MsiRecordGetStringW(record, index, value, ctypes.byref(size)))
                        row.append(value.value)
                    result.append(row)
                finally:
                    self.api.MsiCloseHandle(record)
        finally:
            self.api.MsiCloseHandle(view)

    def close(self):
        self.api.MsiCloseHandle(self.handle)


def version(value):
    return tuple(map(int, value.split('.')))


def matches(row, installed):
    _, minimum, maximum, attributes, _ = row
    flags = int(attributes)
    return ((not minimum or installed > version(minimum) or installed == version(minimum) and flags & 256)
        and (not maximum or installed < version(maximum) or installed == version(maximum) and flags & 512))


def relative(value):
    path = Path(value.replace('\\', '/'))
    if path.is_absolute() or '..' in path.parts or ':' in str(path):
        raise ValueError('Unsafe manifest path')
    return path


def check_payload(directory, manifest):
    expected = {relative(entry['path']): entry['sha256'] for entry in manifest['files']}
    actual = {path.relative_to(directory) for path in directory.rglob('*') if path.is_file()}
    if actual != set(expected):
        raise AssertionError('Payload file inventory differs')
    for path, digest in expected.items():
        if sha(directory / path) != digest:
            raise AssertionError('Payload hash mismatch: ' + str(path))
    return hashlib.sha256(json.dumps(sorted((p.as_posix(), h) for p, h in expected.items())).encode()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--candidate', type=Path, required=True)
    parser.add_argument('--baseline', type=Path, required=True)
    parser.add_argument('--extracted', type=Path, required=True)
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--evidence', type=Path, required=True)
    args = parser.parse_args()
    project = Path(__file__).resolve().parents[3]
    work = args.work.resolve()
    if not work.is_relative_to(project / '.codex') or work.exists():
        raise ValueError('A new project-local .codex workspace is required')
    candidate = args.candidate.resolve()
    baseline = args.baseline.resolve()
    new = json.loads((candidate / 'manifest.json').read_text(encoding='utf-8-sig'))
    old = json.loads((baseline / 'manifest.json').read_text(encoding='utf-8-sig'))
    assert new['lab_only'] is True and version(new['product_version']) > version(old['product_version'])
    for directory, manifest in ((candidate, new), (baseline, old)):
        assert sha(directory / relative(manifest['msi'])) == manifest['msi_sha256']
    new_db = Database(candidate / new['msi'])
    old_db = Database(baseline / old['msi'])
    try:
        properties = dict(new_db.rows('Property', 'Property', 'Value'))
        previous = dict(old_db.rows('Property', 'Property', 'Value'))
        assert 'LAB ONLY' in properties['ProductName']
        assert properties['UpgradeCode'] == previous['UpgradeCode']
        assert properties['ProductCode'] != previous['ProductCode']
        upgrade = new_db.rows('Upgrade', 'UpgradeCode', 'VersionMin', 'VersionMax', 'Attributes', 'ActionProperty')
        downgrade = old_db.rows('Upgrade', 'UpgradeCode', 'VersionMin', 'VersionMax', 'Attributes', 'ActionProperty')
        assert any(row[4] == 'WIX_UPGRADE_DETECTED' and matches(row, version(previous['ProductVersion'])) for row in upgrade)
        assert any(row[4] == 'WIX_DOWNGRADE_DETECTED' and matches(row, version(properties['ProductVersion'])) for row in downgrade)
        launch = new_db.rows('LaunchCondition', 'Condition', 'Description')
        assert any('WIX_DOWNGRADE_DETECTED' in row[0] for row in launch)
        actions = dict(new_db.rows('InstallExecuteSequence', 'Action', 'Sequence'))
        assert int(actions['InstallInitialize']) < int(actions['RemoveExistingProducts']) < int(actions['InstallServices'])
        services = new_db.rows('ServiceInstall', 'Name', 'ServiceType')
        assert len(services) == 5 and all(kind == '16' for _, kind in services)
        files = new_db.rows('File', 'File', 'FileName')
        assert not any(name.lower().endswith(('.sys', '.inf', '.cat')) for _, name in files)
        file_ids = {identifier for identifier, _ in files}
        assert len(file_ids) == len(new['files'])
        special = {'service/kermaria.agent.exe': 'ServiceExe', 'host/kermaria.servicehost.exe': 'HostExe', 'updater/kermaria.update.service.exe': 'UpdateExe'}
        for entry in new['files']:
            path = relative(entry['path']).as_posix()
            identifier = special.get(path.casefold(), 'I' + hashlib.sha256(('file/' + path).casefold().encode()).hexdigest()[:30])
            assert identifier in file_ids
            assert sha(args.extracted / 'File' / identifier) == entry['sha256'], path
        database_result = {'upgradeDetectedForBaseline': True, 'downgradeDetectedByBaseline': True,
            'transactionalRemoveSequence': True, 'sameUpgradeFamily': True, 'differentProductCode': True,
            'kernelDriverServiceCount': 0, 'driverInfSysCatFiles': 0, 'cabPayloadHashesVerified': len(file_ids)}
    finally:
        new_db.close()
        old_db.close()
    # This is an isolated file replacement/restore experiment, NOT msiexec /i.
    work.mkdir(parents=True)
    current, staged, previous_dir, failed = (work / name for name in ('current', 'staged', 'previous', 'failed-candidate'))
    shutil.copytree(baseline / 'payload', current)
    baseline_hash = check_payload(current, old)
    state = work / 'user-state-fixture.txt'
    state.write_text('LAB_ONLY_NON_RUNTIME_FIXTURE\n', encoding='utf-8')
    state_hash = sha(state)
    shutil.copytree(candidate / 'payload', staged)
    check_payload(staged, new)
    # Every moved directory has been resolved under this newly created workspace.
    assert all(path.resolve().is_relative_to(work) for path in (current, staged, previous_dir, failed))
    current.rename(previous_dir)
    staged.rename(current)
    candidate_hash = check_payload(current, new)
    assert sha(state) == state_hash
    # File-level repair simulation: restore a deliberately altered staged file.
    repair_entry = next(entry for entry in new['files'] if relative(entry['path']).as_posix().casefold() == 'service/kermaria.agent.dll')
    repaired = current / relative(repair_entry['path'])
    with repaired.open('r+b') as output:
        output.seek(512)
        byte = output.read(1)
        output.seek(512)
        output.write(bytes([byte[0] ^ 1]))
    assert sha(repaired) != repair_entry['sha256']
    shutil.copyfile(candidate / relative('payload') / relative(repair_entry['path']), repaired)
    assert check_payload(current, new) == candidate_hash and sha(state) == state_hash
    # Simulate uninstall without deleting anything: move only the staged product.
    uninstalled = work / 'simulated-uninstalled'
    current.rename(uninstalled)
    assert sha(state) == state_hash and not current.exists()
    uninstalled.rename(current)
    current.rename(failed)
    previous_dir.rename(current)
    assert check_payload(current, old) == baseline_hash and sha(state) == state_hash
    tampered = work / 'tampered-agent.dll'
    entry = next(entry for entry in new['files'] if relative(entry['path']).as_posix().casefold() == 'service/kermaria.agent.dll')
    shutil.copyfile(candidate / 'payload' / relative(entry['path']), tampered)
    with tampered.open('r+b') as output:
        output.seek(512)
        byte = output.read(1)
        output.seek(512)
        output.write(bytes([byte[0] ^ 1]))
    assert sha(tampered) != entry['sha256']
    assert check_payload(current, old) == baseline_hash
    result = {'scope': 'READ_ONLY_MSI_CAB_AND_ISOLATED_FILE_STAGING', 'baselineVersion': old['product_version'],
        'candidateVersion': new['product_version'], 'databaseChecks': database_result, 'stagingUpgradeVerified': True,
        'stagingRepairRestoredFile': True, 'stagingUninstallMovedProductOnly': True,
        'stagingRollbackRestoredBaseline': True, 'stateFixturePreserved': True, 'tamperedPayloadRejectedByHash': True,
        'baselineAggregate': baseline_hash, 'candidateAggregate': candidate_hash,
        'msiexecInstallExecuted': False, 'windowsInstallerNativeUpgradeRollbackQualified': False, 'windowsInstallerNativeRepairUninstallQualified': False,
        'servicesStarted': False, 'driverInstalled': False, 'runtimeProfileOrPolicyCreated': False}
    args.evidence.write_text(json.dumps(result, indent=2), encoding='utf-8')
    print(json.dumps(result))


if __name__ == '__main__':
    main()
