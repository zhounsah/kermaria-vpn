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
    services = rows('SELECT `Name`, `Arguments`, `Dependencies`, `StartType`, `ServiceType`, `Component_` FROM `ServiceInstall`', 6)
    expected = {
        'KermariaVpnService': ('--role supervisor', {'KermariaVpnPolicy', 'KermariaVpnTrayManager'}, 'HostServices'),
        'KermariaVpnPolicy': ('--role policy', set(), 'HostServices'),
        'KermariaVpnTrayManager': ('--role tray', set(), 'HostServices'),
        'KermariaVpnTunnel': ('--service-tunnel', {'KermariaVpnPolicy'}, 'TunnelService'),
        'KermariaVpnUpdater': ('--service-updater', set(), 'UpdaterService'),
    }
    assert len(services) == len(expected)
    for name, arguments, deps, start, kind, component in services:
        arg, dependencies, owner = expected.pop(name)
        # MSI encodes the MULTI_SZ separator as [~].
        assert arguments == arg and set(filter(None, deps.split('[~]'))) == dependencies, (name, deps)
        assert (start, kind, component) == ('3' if name == 'KermariaVpnUpdater' else '2', '16', owner), (name, start, kind, component)
    assert not expected
    controls = rows('SELECT `Name`, `Event` FROM `ServiceControl`', 2)
    assert len(controls) == 5 and {x[0] for x in controls} == {x[0] for x in services}
    assert all(int(event) & 160 == 160 for _, event in controls), controls
    assert all(bool(int(event) & 1) == (name != "KermariaVpnUpdater") for name, event in controls), controls
    actions = dict(rows('SELECT `Action`, `Sequence` FROM `InstallExecuteSequence`', 2))
    assert int(actions['InstallInitialize']) < int(actions['RemoveExistingProducts']) < int(actions['InstallServices'])
    props = dict(rows('SELECT `Property`, `Value` FROM `Property`', 2))
    assert props['ProductVersion'] == '0.6.0'
    assert props['UpgradeCode'].upper() == '{765DFBBE-AB8C-4849-BB07-126909B0BE96}'
    registry = rows('SELECT `Root`, `Key`, `Name`, `Value` FROM `Registry`', 4)
    assert ['2', r'Software\Microsoft\Windows\CurrentVersion\Run', 'Kermaria VPN', '"[INSTALLFOLDER]Kermaria.L3Active.Client.exe" --tray'] in registry
    config = rows('SELECT `Name`, `Event`, `ResetPeriod`, `Actions`, `DelayActions`, `Component_` FROM `MsiServiceConfigFailureActions`', 6)
    assert len(config) == 5
    assert {row[0] for row in config} == {row[0] for row in services}
    for name, event, reset, failure_actions, delays, component in config:
        assert event == '5' and reset == '86400', (name, event, reset)
        assert failure_actions == '1[~]1[~]1' and delays == '10000[~]30000[~]60000', (name, failure_actions, delays)
        assert component == next(service[5] for service in services if service[0] == name)
    assert int(actions['InstallServices']) < int(actions['MsiConfigureServices']) < int(actions['StartServices'])
    print('PASS : tables MSI, cinq services, dépendances, suppression majeure, Run et récupération ; aucune installation')
finally:
    msi.MsiCloseHandle(db)

