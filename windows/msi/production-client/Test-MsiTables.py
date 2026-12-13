"""Inspect a built MSI offline; no installation or service operations."""
import ctypes
from ctypes import wintypes
import argparse
from OpenVpnMsiContract import assert_client_variant

parser = argparse.ArgumentParser()
parser.add_argument('msi')
parser.add_argument('version', nargs='?', default='1.0.0')
parser.add_argument('--openvpn-community-candidate', action='store_true')
args = parser.parse_args()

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
check(msi.MsiOpenDatabaseW(args.msi, None, ctypes.byref(db)))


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
    assert props['ProductVersion'] == args.version
    assert props['CandidateShippingState'] == 'NO_GO'
    assert props['UpgradeCode'].upper() == '{D708401E-830A-47A6-B8F0-C0B74B3935B4}'
    upgrades = rows('SELECT `UpgradeCode`, `Attributes`, `ActionProperty` FROM `Upgrade`', 3)
    assert any(code.upper() == '{765DFBBE-AB8C-4849-BB07-126909B0BE96}' for code, _, _ in upgrades)
    replacement = [(code.upper(), action) for code, attributes, action in upgrades if not int(attributes) & 2]
    assert replacement == [(props['UpgradeCode'].upper(), 'WIX_UPGRADE_DETECTED')]
    services = rows('SELECT `Name`, `StartType` FROM `ServiceInstall`', 2)
    service_registry_signatures = {
        signature: key.rsplit('\\', 1)[-1]
        for signature, key, name in rows('SELECT `Signature_`, `Key`, `Name` FROM `RegLocator`', 3)
        if key.startswith('SYSTEM\\CurrentControlSet\\Services\\') and name == 'ImagePath'
    }
    service_searches = [
        (prop, service_registry_signatures[signature])
        for prop, signature in rows('SELECT `Property`, `Signature_` FROM `AppSearch`', 2)
        if prop.startswith('KERMARIA_EXISTING_') and signature in service_registry_signatures
    ]
    assert {name for _, name in service_searches} == {name for name, _ in services}
    messages = dict(launches)
    for prop, name in service_searches:
        message = messages[f'Installed OR WIX_UPGRADE_DETECTED OR NOT {prop}']
        assert name in message and 'Applications installées' in message and 'administrateur Windows' in message
    dependencies = {
        'KermariaVpnClientService': {'KermariaVpnClientPolicy', 'KermariaVpnClientTrayManager', 'KermariaVpnClientTunnel'},
        'KermariaVpnClientPolicy': set(),
        'KermariaVpnClientTrayManager': set(),
        'KermariaVpnClientTunnel': {'KermariaVpnClientPolicy'},
        'KermariaVpnClientUpdater': set(),
    }
    automatic = dependencies.keys() - {'KermariaVpnClientUpdater'}
    assert dict(services) == {name: '2' if name in automatic else '4' for name in dependencies}
    service_rows = rows('SELECT `Name`, `Dependencies`, `ServiceType`, `StartName` FROM `ServiceInstall`', 4)
    assert {name: set(dep for dep in value.split('[~]') if dep) for name, value, _, _ in service_rows} == dependencies
    assert all(kind == '16' and account == 'LocalSystem' for _, _, kind, account in service_rows)
    assert all(not any(word in value.casefold() for word in ('lab', 'prod', 'candidate', 'test', 'qualification')) for row in rows('SELECT `Name`, `DisplayName` FROM `ServiceInstall`', 2) for value in row)
    directories = {key:(parent, name.split('|')[-1]) for key,parent,name in rows('SELECT `Directory`, `Directory_Parent`, `DefaultDir` FROM `Directory`', 3)}
    assert directories['PRODUCTFOLDER'] == ('ProgramFiles64Folder', 'Kermaria VPN')
    assert directories['INSTALLFOLDER'] == ('PRODUCTFOLDER', 'Client')
    assert not any(any(word in name.casefold() for word in ('lab_only', 'production candidate', 'qualification')) for _, name in directories.values())
    controls = rows('SELECT `Name`, `Event`, `Wait` FROM `ServiceControl`', 3)
    assert {name: (event, wait) for name, event, wait in controls} == {
        name: ('163' if name in automatic else '162', '1') for name in dependencies
    }
    recovery = rows('SELECT `ServiceName`, `NewService`, `FirstFailureActionType`, `SecondFailureActionType`,'
                    ' `ThirdFailureActionType`, `ResetPeriodInDays`, `RestartServiceDelayInSeconds`,'
                    ' `ProgramCommandLine`, `RebootMessage` FROM `Wix4ServiceConfig`', 9)
    assert {name: rest for name, *rest in recovery} == {
        name: ['1', 'restart', 'restart', 'none', '1', '10', '', ''] for name in automatic
    }
    actions = {a:(c, int(s)) for a,c,s in rows('SELECT `Action`, `Condition`, `Sequence` FROM `InstallExecuteSequence`', 3)}
    assert actions['AppSearch'][1] < actions['LaunchConditions'][1] < actions['InstallInitialize'][1]
    ui = {a:int(s) for a,s in rows('SELECT `Action`, `Sequence` FROM `InstallUISequence`', 2)}
    assert ui['InitializeClientInstallFolder'] < ui['AppSearch'] < ui['LaunchConditions']
    assert ['KERMARIA_CLIENTROOT_OCCUPIED','ExistingClientInstallDirectory'] in rows('SELECT `Property`, `Signature_` FROM `AppSearch`',2)
    assert actions['CheckClientUpgradeOwnership'][1] < actions['InstallInitialize'][1] < actions['RemoveExistingProducts'][1] < actions['InstallFiles'][1]
    assert actions['RequireClientConfigurationChoice'][1] < actions['InstallInitialize'][1]
    assert actions['StopServices'][1] < actions['RestoreClientConfiguration'][1] < actions['StageClientConfigurationReset'][1] < actions['CommitClientConfigurationReset'][1] < actions['InstallFiles'][1]
    assert all('RESET' in actions[action][0] and 'NOT Installed' in actions[action][0]
               for action in ('RestoreClientConfiguration', 'StageClientConfigurationReset', 'CommitClientConfigurationReset'))
    assert {value for [value] in rows("SELECT `Value` FROM `RadioButton` WHERE `Property`='KERMARIA_CLIENT_CONFIG'", 1)} == {'KEEP', 'RESET'}
    assert ['KERMARIA_ENABLE_CLIENT_ACCESS','1'] in rows('SELECT `Property`, `Value` FROM `CheckBox`', 2)
    assert actions['StageClientConfigurationReset'][1] < actions['RollbackInstallerClientAccess'][1] < actions['AuthorizeInstallerClientAccess'][1] < actions['CommitInstallerClientAccess'][1] < actions['StartServices'][1]
    assert all('NOT Installed' in actions[action][0] and 'KERMARIA_ENABLE_CLIENT_ACCESS = 1' in actions[action][0]
               for action in ('RollbackInstallerClientAccess', 'AuthorizeInstallerClientAccess', 'CommitInstallerClientAccess'))
    assert actions['StartServices'][0] == ''
    assert actions['InstallServices'][1] < actions['Wix4SchedServiceConfig_X64'][1] < actions['StartServices'][1] < actions['InstallFinalize'][1]
    assert 'NOT REMOVE~="ALL"' in actions['Wix4SchedServiceConfig_X64'][0]
    custom = {a:(int(t),s,v) for a,t,s,v in rows('SELECT `Action`, `Type`, `Source`, `Target` FROM `CustomAction`', 4)}
    assert all(custom[action][2] == f'{command} [ProductCode] "[UserSID]"'
               for action, command in (('StageClientConfigurationReset', 'reset'), ('RestoreClientConfiguration', 'restore'), ('CommitClientConfigurationReset', 'commit')))
    assert custom['AuthorizeInstallerClientAccess'][2] == 'authorize [ProductCode] [UserSID]'
    default = 'DefaultInteractiveClientAccess'
    assert default not in actions and ui['AppSearch'] < ui[default] < ui['WelcomeDlg']
    assert custom[default] == (51, 'KERMARIA_ENABLE_CLIENT_ACCESS', '1')
    assert [default, 'UILevel = 5 AND NOT Installed AND UserSID AND NOT KERMARIA_ENABLE_CLIENT_ACCESS AND NOT KERMARIA_EXISTING_CLIENT_DATA'] in rows('SELECT `Action`, `Condition` FROM `InstallUISequence`', 2)
    assert not rows("SELECT `Value` FROM `Property` WHERE `Property`='KERMARIA_ENABLE_CLIENT_ACCESS'", 1)
    assert not any('ProductionGuard' in action or 'MissingProductionReceipt' in action for action in custom)
    assert 'ConfigureKermariaRecovery' not in custom
    assert custom['Wix4ExecServiceConfig_X64'][0] & 0xC00 == 0xC00
    assert custom['Wix4RollbackServiceConfig_X64'][0] & 0xD00 == 0xD00
    admin = rows('SELECT `Action` FROM `AdminExecuteSequence`', 1)
    assert all([action] not in admin for action in ('ProductionGuardCheck', 'ProductionGuardRepair', 'ProductionGuardUninstall'))
    files = rows('SELECT `FileName` FROM `File`', 1)
    names = [row[0].split('|')[-1].lower() for row in files]
    assert_client_variant(props, names, args.openvpn_community_candidate)
    assert 'wintun.dll' in names and not any('applylab' in x for x in names)
    assert not any('programdata' in x[0].lower() for x in rows('SELECT `DefaultDir` FROM `Directory`', 1))
    print('PASS: offline MSI identity, same-family upgrade, configuration choice and rollback sequence')
finally:
    msi.MsiCloseHandle(db)
