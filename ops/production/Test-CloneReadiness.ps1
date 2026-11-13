[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$CloneName,
    [Parameter(Mandatory)][guid]$CloneMachineGuid,
    [Parameter(Mandatory)][string]$OldDirectory,
    [Parameter(Mandatory)][string]$OldManifest,
    [Parameter(Mandatory)][string]$OldManifestSha256,
    [Parameter(Mandatory)][string]$NewDirectory,
    [Parameter(Mandatory)][string]$NewManifest,
    [Parameter(Mandatory)][string]$NewManifestSha256,
    [Parameter(Mandatory)][string]$ConfigBackup
)
. "$PSScriptRoot\CloneCommon.ps1"
$serviceName = 'KermariaVpnControlApiLab'
$configPath = Join-Path $env:ProgramData 'KermariaVPN\DEV\ControlApi\service.json'
$releaseRoot = 'C:\LAB_ONLY\KermariaVPN\RC2Admin\releases'
function Assert-ProtectedPath([string]$Path, [bool]$Secret = $false) {
    $item = Get-Item -LiteralPath $Path -Force
    while ($null -ne $item) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Reparse point interdit.' }
        $acl = Get-Acl -LiteralPath $item.FullName
        $owner = (New-Object Security.Principal.NTAccount($acl.Owner)).Translate([Security.Principal.SecurityIdentifier]).Value
        if ($owner -notin @('S-1-5-18','S-1-5-32-544')) { throw 'Propriétaire non fiable.' }
        foreach ($rule in $acl.Access) {
            if ($rule.AccessControlType -ne 'Allow' -or ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly)) { continue }
            $sid = $rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
            $mask = [Security.AccessControl.FileSystemRights]::Write -bor [Security.AccessControl.FileSystemRights]::Delete -bor [Security.AccessControl.FileSystemRights]::ChangePermissions -bor [Security.AccessControl.FileSystemRights]::TakeOwnership
            if ($Secret -and -not $item.PSIsContainer) { $mask = $mask -bor [Security.AccessControl.FileSystemRights]::ReadData }
            if (($rule.FileSystemRights -band $mask) -and $sid -notin @('S-1-5-18','S-1-5-32-544')) { throw 'ACL non fiable.' }
        }
        $parentPath = Split-Path -LiteralPath $item.FullName -Parent
        $item = if ($parentPath) { Get-Item -LiteralPath $parentPath -Force } else { $null }
    }
}
function Get-ApiService { Get-CimInstance Win32_Service -Filter "Name='$serviceName'" }
Assert-CloneIdentity $CloneName $CloneMachineGuid.ToString()
foreach ($path in @($OldDirectory,$NewDirectory)) {
    $resolved = (Resolve-Path -LiteralPath $path).Path.TrimEnd('\')
    if (-not $resolved.StartsWith($releaseRoot + '\', [StringComparison]::OrdinalIgnoreCase)) { throw 'Release hors racine LAB_ONLY.' }
    Assert-ProtectedPath $resolved
    foreach ($item in @(Get-ChildItem -LiteralPath $resolved -Recurse -Force)) { Assert-ProtectedPath $item.FullName }
}
if ((Resolve-Path $OldDirectory).Path -ieq (Resolve-Path $NewDirectory).Path) { throw 'Releases identiques.' }
Assert-Manifest $OldDirectory $OldManifest $OldManifestSha256
Assert-Manifest $NewDirectory $NewManifest $NewManifestSha256
Assert-ProtectedPath $configPath $true
Assert-ProtectedPath $ConfigBackup $true
if ((Get-FileHash -LiteralPath $configPath).Hash -cne (Get-FileHash -LiteralPath $ConfigBackup).Hash) { throw 'Sauvegarde de configuration différente.' }
$settings = Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json
if ($settings.mode -cne 'LAB_ONLY' -or $settings.port -ne 5088 -or $null -ne $settings.machine) { throw 'Configuration hors périmètre du clone.' }
$service = Get-ApiService
$oldImage = '"' + (Join-Path $OldDirectory 'Kermaria.ControlApi.exe') + '" --service-lab'
if ($null -eq $service -or $service.PathName -cne $oldImage -or $service.State -cne 'Running' -or $service.StartMode -cne 'Manual' -or $service.StartName -cne 'LocalSystem') { throw 'Service existant non conforme.' }
$softObserved = @(Get-SoftEtherSnapshot)
Assert-FreePorts 5088 5443 $service.ProcessId
Write-Output "Prévol LAB_ONLY réussi ; services SoftEther détectés par nom : $($softObserved.Count). Isolation réseau complète et disponibilité des tunnels à vérifier séparément."
