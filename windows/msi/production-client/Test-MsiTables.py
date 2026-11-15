"""Inspect a built MSI offline; no installation or service operations."""
import ctypes
from ctypes import wintypes
import sys

msi = ctypes.WinDLL("msi", use_last_error=True)
for name, types in {
    "MsiOpenDatabaseW": [wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.POINTER(wintypes.UINT)],
    "MsiDatabaseOpenViewW": [wintypes.UINT, wintypes.LPCWSTR, ctypes.POINTER(wintypes.UINT)],
    "MsiViewExecute": [wintypes.UINT, wintypes.UINT],
    "MsiViewFetch": [wintypes.UINT, ctypes.POINTER(wintypes.UINT)],
    "MsiRecordGetStringW": [wintypes.UINT, wintypes.UINT, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)],
    "MsiCloseHandle": [wintypes.UINT],
}.items():
    getattr(msi, name).argtypes = types
    getattr(msi, name).restype = wintypes.UINT


def check(code):
    if code:
        raise RuntimeError(f"Windows Installer error {code}")


db = wintypes.UINT()
check(msi.MsiOpenDatabaseW(sys.argv[1], None, ctypes.byref(db)))


def rows(query, count):
    view = wintypes.UINT()
    check(msi.MsiDatabaseOpenViewW(db, query, ctypes.byref(view)))
    try:
        check(msi.MsiViewExecute(view, 0))
        result = []
        while True:
            record = wintypes.UINT()
            code = msi.MsiViewFetch(view, ctypes.byref(record))
            if code == 259:
                return result
            check(code)
            try:
                row = []
                for index in range(1, count + 1):
                    size = wintypes.DWORD(8192)
                    value = ctypes.create_unicode_buffer(size.value)
                    check(msi.MsiRecordGetStringW(record, index, value, ctypes.byref(size)))
                    row.append(value.value)
                result.append(row)
            finally:
                msi.MsiCloseHandle(record)
    finally:
        msi.MsiCloseHandle(view)

try:
    props = dict(rows('SELECT `Property`, `Value` FROM `Property`', 2))
    assert props['ProductVersion'] == '1.0.0'
    assert props['ProductName'] == 'Kermaria VPN'
    assert props['CandidateShippingState'] == 'NO_GO'
    assert props['UpgradeCode'].upper() == '{D708401E-830A-47A6-B8F0-C0B74B3935B4}'
    upgrades = rows('SELECT `UpgradeCode`, `Attributes` FROM `Upgrade`', 2)
    assert any(code.upper() == '{765DFBBE-AB8C-4849-BB07-126909B0BE96}' for code, _ in upgrades)
    assert all(int(attributes) & 2 for _, attributes in upgrades)
    services = rows('SELECT `Name`, `StartType` FROM `ServiceInstall`', 2)
    assert dict(services).get('KermariaVpnUpdater') == '4'
    assert len(services) == 5
    assert all(not any(word in value.casefold() for word in ('lab', 'prod', 'candidate', 'test', 'qualification')) for row in rows('SELECT `Name`, `DisplayName` FROM `ServiceInstall`', 2) for value in row)
    directories = {key:(parent, name.split('|')[-1]) for key,parent,name in rows('SELECT `Directory`, `Directory_Parent`, `DefaultDir` FROM `Directory`', 3)}
    assert directories['PRODUCTFOLDER'] == ('ProgramFiles64Folder', 'Kermaria VPN')
    assert directories['INSTALLFOLDER'] == ('PRODUCTFOLDER', 'Client')
    assert not any(any(word in name.casefold() for word in ('lab_only', 'production candidate', 'qualification')) for _, name in directories.values())
    controls = rows('SELECT `Name`, `Event` FROM `ServiceControl`', 2)
    assert not int(dict(controls)['KermariaVpnUpdater']) & 1
    actions = {a:(c, int(s)) for a,c,s in rows('SELECT `Action`, `Condition`, `Sequence` FROM `InstallExecuteSequence`', 3)}
    assert 'RemoveExistingProducts' not in actions
    assert actions['ProductionGuardCheck'][0] == ''
    assert actions['ProductionGuardCheck'][1] < actions['InstallInitialize'][1]
    custom = {a:(int(t),s,v) for a,t,s,v in rows('SELECT `Action`, `Type`, `Source`, `Target` FROM `CustomAction`', 4)}
    kind, source, target = custom['ProductionGuardCheck']
    assert kind & 63 == 2 and not kind & 64
    assert source == 'ProductionGuardBinary' and '--check' in target and '[OriginalDatabase]' in target and '--phase install' in target
    admin = rows('SELECT `Action` FROM `AdminExecuteSequence`', 1)
    assert ['ProductionGuardCheck'] not in admin
    files = rows('SELECT `FileName` FROM `File`', 1)
    names = [row[0].split('|')[-1].lower() for row in files]
    assert 'wintun.dll' in names and not any('applylab' in x for x in names)
    assert not any('programdata' in x[0].lower() for x in rows('SELECT `DefaultDir` FROM `Directory`', 1))
    print('PASS: offline MSI identity, detect-only upgrades, disabled updater and guard sequence')
finally:
    msi.MsiCloseHandle(db)
