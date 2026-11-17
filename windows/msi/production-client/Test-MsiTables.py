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
    launches = rows('SELECT `Condition`, `Description` FROM `LaunchCondition`', 2)
    assert any(condition == 'VersionNT64 AND KERMARIA_WINDOWS_BUILD >= 22000' for condition, _ in launches)
    assert ['KERMARIA_WINDOWS_BUILD', 'KermariaWindowsBuildRegistry'] in rows('SELECT `Property`, `Signature_` FROM `AppSearch`', 2)
    assert ['2', r'SOFTWARE\Microsoft\Windows NT\CurrentVersion', 'CurrentBuildNumber', '18'] in rows('SELECT `Root`, `Key`, `Name`, `Type` FROM `RegLocator`', 4)
    assert any(condition == 'NOT PATCH AND NOT MSIPATCHREMOVE AND NOT TRANSFORMS' and 'non pris en charge' in message.casefold() for condition, message in launches)
    props = dict(rows('SELECT `Property`, `Value` FROM `Property`', 2))
    assert 'KERMARIA_WINDOWS_BUILD' in props.get('SecureCustomProperties', '').split(';')
    assert props['InstallationMode'] == 'EMPTY'
    assert props['VpnAdmissionDefault'] == 'DENY'
    assert not {'KVPRECEIPT','KVPRECEIPTSHA256'} & set(props.get('SecureCustomProperties','').split(';'))
    expected_version = sys.argv[2] if len(sys.argv) > 2 else '1.0.0'
    assert props['ProductVersion'] == expected_version
    assert props['ProductName'] == 'Kermaria VPN'
    assert props['CandidateShippingState'] == 'NO_GO'
    assert props['UpgradeCode'].upper() == '{D708401E-830A-47A6-B8F0-C0B74B3935B4}'
    upgrades = rows('SELECT `UpgradeCode`, `Attributes` FROM `Upgrade`', 2)
    assert any(code.upper() == '{765DFBBE-AB8C-4849-BB07-126909B0BE96}' for code, _ in upgrades)
    assert all(int(attributes) & 2 for _, attributes in upgrades)
    services = rows('SELECT `Name`, `StartType` FROM `ServiceInstall`', 2)
    assert dict(services).get('KermariaVpnClientUpdater') == '4'
    assert len(services) == 5
    assert all(int(start) in (3,4) for _,start in services)
    assert all(not any(word in value.casefold() for word in ('lab', 'prod', 'candidate', 'test', 'qualification')) for row in rows('SELECT `Name`, `DisplayName` FROM `ServiceInstall`', 2) for value in row)
    directories = {key:(parent, name.split('|')[-1]) for key,parent,name in rows('SELECT `Directory`, `Directory_Parent`, `DefaultDir` FROM `Directory`', 3)}
    assert directories['PRODUCTFOLDER'] == ('ProgramFiles64Folder', 'Kermaria VPN')
    assert directories['INSTALLFOLDER'] == ('PRODUCTFOLDER', 'Client')
    assert not any(any(word in name.casefold() for word in ('lab_only', 'production candidate', 'qualification')) for _, name in directories.values())
    controls = rows('SELECT `Name`, `Event` FROM `ServiceControl`', 2)
    assert all(not int(event) & 1 for _,event in controls)
    actions = {a:(c, int(s)) for a,c,s in rows('SELECT `Action`, `Condition`, `Sequence` FROM `InstallExecuteSequence`', 3)}
    assert actions['AppSearch'][1] < actions['LaunchConditions'][1] < actions['InstallInitialize'][1]
    ui = {a:int(s) for a,s in rows('SELECT `Action`, `Sequence` FROM `InstallUISequence`', 2)}
    assert ui['InitializeClientInstallFolder'] < ui['AppSearch'] < ui['LaunchConditions']
    assert ['KERMARIA_CLIENTROOT_OCCUPIED','ExistingClientInstallDirectory'] in rows('SELECT `Property`, `Signature_` FROM `AppSearch`',2)
    assert 'RemoveExistingProducts' not in actions
    custom = {a:(int(t),s,v) for a,t,s,v in rows('SELECT `Action`, `Type`, `Source`, `Target` FROM `CustomAction`', 4)}
    assert not any('ProductionGuard' in action or 'MissingProductionReceipt' in action for action in custom)
    assert 'ConfigureKermariaRecovery' not in custom
    assert ['KERMARIA_PREVIOUS_CLIENT_FAMILY'] in rows('SELECT `ActionProperty` FROM `Upgrade`',1)
    admin = rows('SELECT `Action` FROM `AdminExecuteSequence`', 1)
    assert all([action] not in admin for action in ('ProductionGuardCheck', 'ProductionGuardRepair', 'ProductionGuardUninstall'))
    files = rows('SELECT `FileName` FROM `File`', 1)
    names = [row[0].split('|')[-1].lower() for row in files]
    assert 'wintun.dll' in names and not any('applylab' in x for x in names)
    assert not any('programdata' in x[0].lower() for x in rows('SELECT `DefaultDir` FROM `Directory`', 1))
    print('PASS: offline MSI identity, detect-only upgrades, disabled updater and guard sequence')
finally:
    msi.MsiCloseHandle(db)
