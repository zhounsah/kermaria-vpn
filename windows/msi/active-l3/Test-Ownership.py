"""Read-only MSI ownership checks; no msiexec or lifecycle execution."""
import sys
from qualify_lab_candidate import Database

db = Database(sys.argv[1])
try:
    directories = {row[0]: row[1] for row in db.rows('Directory', 'Directory', 'Directory_Parent')}
    def under(directory, ancestor):
        seen = set()
        while directory and directory not in seen:
            if directory == ancestor:
                return True
            seen.add(directory)
            directory = directories.get(directory)
        return False
    components = db.rows('Component', 'Component', 'Directory_')
    assert all(under(directory, 'INSTALLFOLDER') or directory == 'PROGRAMMENUFOLDER' for _, directory in components)
    assert directories['INSTALLFOLDER'] == 'ProgramFiles64Folder'
    assert directories['PROGRAMMENUFOLDER'] == 'ProgramMenuFolder'
    registry = db.rows('Registry', 'Root', 'Key', 'Name', 'Value')
    assert sorted(registry) == sorted([
        ['2', r'Software\Microsoft\Windows\CurrentVersion\Run', 'Kermaria VPN', '"[INSTALLFOLDER]Kermaria.L3Active.Client.exe" --tray'],
        ['2', r'Software\Kermaria\VpnClient', 'Installed', '#1'],
    ])
    assert db.rows('RemoveFile', 'FileKey', 'Component_', 'FileName', 'DirProperty', 'InstallMode') == [
        ['RemoveProgramMenu', 'Shortcut', '', 'PROGRAMMENUFOLDER', '2']]
    actions = db.rows('CustomAction', 'Action', 'Type', 'Source', 'Target')
    assert sorted(actions) == sorted([
        ['ConfigureKermariaRecovery', '3090', 'HostExe', '--configure-recovery'],
        ['WixUIValidatePath_X64', '65', 'WixUiCa_X64', 'ValidatePath'],
    ])
    files = db.rows('File', 'FileName')
    assert not any(name.lower().split('|')[-1].endswith(('.sys', '.inf', '.cat', '.pfx', '.p12', '.key', '.pem')) for name, in files)
    print('PASS MSI ownership: installation/menu only, exact registry/remove/custom actions; no native execution')
finally:
    db.close()
