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
    [Parameter(Mandatory)][string]$ConfigBackup,
    [switch]$PreflightOnly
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
function Test-Health($settings) {
    $response = Invoke-RestMethod -Uri 'http://127.0.0.1:5088/api/v1/health' -Headers @{ Authorization = ('Bearer ' + $settings.auditorToken) } -TimeoutSec 10
    if ($response.mode -cne 'LAB_ONLY' -or $response.apiState -cne 'available') { throw 'Santé API invalide.' }
}
function Set-ServiceImage([string]$Path) {
    $image = '"' + (Join-Path $Path 'Kermaria.ControlApi.exe') + '" --service-lab'
    & sc.exe config $serviceName 'binPath=' $image | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Modification SCM refusée ou échouée.' }
    if ((Get-ApiService).PathName -cne $image) { throw 'Image SCM inattendue.' }
}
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
$softBefore = @(Get-SoftEtherSnapshot)
Assert-FreePorts 5088 5443 $service.ProcessId
Test-Health $settings
$configHash = (Get-FileHash -LiteralPath $configPath).Hash
if ($PreflightOnly) { Write-Output 'Prévol réussi ; aucune modification SCM.'; return }
$stopCompleted = $false
try {
    Stop-Service -Name $serviceName -ErrorAction Stop
    (Get-Service $serviceName).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
    $stopCompleted = $true
    Assert-FreePorts 5088 5443 0
    if ((Get-ApiService).PathName -cne $oldImage) { throw 'Image SCM modifiée pendant le prévol.' }
    Set-ServiceImage $NewDirectory
    Start-Service -Name $serviceName -ErrorAction Stop
    (Get-Service $serviceName).WaitForStatus('Running', [TimeSpan]::FromSeconds(30))
    $newService = Get-ApiService
    Assert-FreePorts 5088 5443 $newService.ProcessId
    Test-Health $settings
    if ((Get-FileHash -LiteralPath $configPath).Hash -cne $configHash) { throw 'Configuration modifiée.' }
    if (($softBefore -join "`n") -cne (@(Get-SoftEtherSnapshot) -join "`n")) { throw 'État SoftEther modifié.' }
    Write-Output 'Mise à niveau clone réussie : SCM, santé API et état SoftEther vérifiés.'
} catch {
    $failure = $_
    if (-not $stopCompleted) { throw 'Arrêt non confirmé : aucune tentative de retour automatique ; inspection SCM requise.' }
    try {
        $current = Get-ApiService
        $newImage = '"' + (Join-Path $NewDirectory 'Kermaria.ControlApi.exe') + '" --service-lab'
        if ($current.PathName -cne $oldImage -and $current.PathName -cne $newImage) { throw 'Propriété SCM perdue ; retour arrière manuel requis.' }
        if ($current.State -ne 'Stopped') { Stop-Service -Name $serviceName -ErrorAction Stop; (Get-Service $serviceName).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30)) }
        Assert-Manifest $OldDirectory $OldManifest $OldManifestSha256
        if ($current.PathName -cne $oldImage) { Set-ServiceImage $OldDirectory }
        Start-Service -Name $serviceName -ErrorAction Stop
        (Get-Service $serviceName).WaitForStatus('Running', [TimeSpan]::FromSeconds(30))
        Assert-FreePorts 5088 5443 (Get-ApiService).ProcessId
        Test-Health $settings
        if ((Get-FileHash -LiteralPath $configPath).Hash -cne $configHash) { throw 'Configuration modifiée pendant le retour arrière.' }
        if (($softBefore -join "`n") -cne (@(Get-SoftEtherSnapshot) -join "`n")) { throw 'État SoftEther différent après retour arrière.' }
        Write-Warning 'Ancienne image SCM restaurée et santé API vérifiée ; journaux et données conservés.'
    } catch { throw "Échec du retour arrière ciblé : $($_.Exception.Message)" }
    throw "Mise à niveau échouée : $($failure.Exception.Message)"
}
