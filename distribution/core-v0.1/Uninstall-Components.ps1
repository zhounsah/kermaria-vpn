[CmdletBinding(SupportsShouldProcess=$true, ConfirmImpact='High')]
param(
    [Parameter(Mandatory)][ValidateSet('LAB_ONLY')][string]$Scope,
    [Parameter(Mandatory)][ValidateSet('serveur','client')][string]$Role,
    [Parameter(Mandatory)][string]$ExpectedManifestSha256,
    [Parameter(Mandatory)][string]$ExpectedComputerName,
    [Parameter(Mandatory)][string]$ExpectedGuestSmbiosUuid
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Install-Common.ps1')

Assert-LabHost $ExpectedComputerName $ExpectedGuestSmbiosUuid
if ($ExpectedManifestSha256 -cnotmatch '^[0-9a-fA-F]{64}$') { throw 'Empreinte attendue invalide.' }
$root = Get-InstallRoot
if (-not (Test-Path -LiteralPath $root -PathType Container)) { throw 'Installation absente.' }
Assert-RootOwner $root $ExpectedGuestSmbiosUuid
$target = Join-Path $root $Role
if (-not (Test-Path -LiteralPath $target -PathType Container)) { throw 'Composant absent.' }
Assert-PathAncestors $target
$statePath = Join-Path $target 'install-state.json'
if (-not (Test-Path -LiteralPath $statePath -PathType Leaf)) { throw 'Marqueur de propriété absent.' }
if ((Get-Item -LiteralPath $statePath).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Marqueur lié interdit.' }
$state = Get-Content -LiteralPath $statePath -Raw -Encoding UTF8 | ConvertFrom-Json
if ($state.schema -notin @(1,2) -or $state.scope -ne 'LAB_ONLY' -or $state.role -ne $Role -or
    $state.guest_uuid -ne $ExpectedGuestSmbiosUuid -or $state.manifest_sha256 -ine $ExpectedManifestSha256) { throw 'Installation non reconnue.' }
$serviceMode = if ($Role -eq 'client') { Get-InstalledServiceMode $state } else { $null }
$manifestPath = Join-Path $target 'manifest.json'
if ((Get-Item -LiteralPath $manifestPath).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Manifeste lié interdit.' }
if ((Get-FileHash -LiteralPath $manifestPath -Algorithm SHA256).Hash -ine $ExpectedManifestSha256) { throw 'Manifeste installé modifié.' }
$manifest = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
Assert-StateManifest $state $manifest $ExpectedManifestSha256 $Role
Assert-InstalledFiles $target $state
if ($Role -eq 'client') {
    $service = Get-CimInstance Win32_Service -Filter "Name='$script:LabServiceName'" -ErrorAction Stop
    Assert-ServiceOwnership $service (Join-Path $target 'agent\Kermaria.Agent.exe') $serviceMode
    if ($service.State -ne 'Stopped' -or $service.StartMode -ne 'Manual') { throw 'Arrêter le service LAB_ONLY avant désinstallation.' }
}
if (-not $PSCmdlet.ShouldProcess("$ExpectedComputerName / $target", 'Désinstaller les composants LAB_ONLY')) { return }

$backup = Join-Path $root ('.rollback-' + $Role + '-' + [guid]::NewGuid().ToString('N'))
$serviceRemoved = $false
$backupVerified = $false
$ownedEntries = @($state.files | ForEach-Object { [pscustomobject]@{ path=$_.path; sha256=$_.sha256 } })
$ownedEntries += [pscustomobject]@{ path='install-state.json'; sha256=(Get-FileHash -LiteralPath $statePath -Algorithm SHA256).Hash.ToLowerInvariant() }
try {
    Copy-Item -LiteralPath $target -Destination $backup -Recurse -ErrorAction Stop
    Assert-InstalledFiles $backup $state
    $backupVerified = $true
    if ($Role -eq 'client') {
        & sc.exe delete $script:LabServiceName | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Suppression SCM échouée.' }
        $serviceRemoved = $true
    }
    Remove-OwnedTree $target $ownedEntries
    Write-Host "Composants $Role retirés. Sauvegarde locale temporaire : $backup"
} catch {
    $failure = $_
    $recovery = 'sauvegarde locale conservée'
    try {
        if ($backupVerified) {
            if (-not (Test-Path -LiteralPath $target)) { New-Item -ItemType Directory -Path $target | Out-Null }
            Assert-PathAncestors $target
            Get-ChildItem -LiteralPath $backup -Force | Copy-Item -Destination $target -Recurse -Force -ErrorAction Stop
            if ($serviceRemoved) {
                $exe = Join-Path $target 'agent\Kermaria.Agent.exe'
                New-Service -Name $script:LabServiceName -BinaryPathName ('"' + $exe + '" ' + $serviceMode) -DisplayName 'Kermaria VPN Agent LAB_ONLY' -StartupType Manual -ErrorAction Stop | Out-Null
                & sc.exe sidtype $script:LabServiceName unrestricted | Out-Null
                if ($LASTEXITCODE -ne 0) { throw 'Restauration SID SCM échouée.' }
            }
            Assert-InstalledFiles $target $state
            $recovery = 'fichiers et service restaurés'
        } else {
            $recovery = 'copie de sauvegarde incomplète ; installation initiale conservée'
        }
    } catch { $recovery = 'rollback incomplet : ' + $_.Exception.Message + ' ; sauvegarde : ' + $backup }
    throw "Désinstallation échouée : $($failure.Exception.Message) ; $recovery"
}
try { Remove-OwnedTree $backup $ownedEntries }
catch { Write-Warning "Sauvegarde résiduelle à traiter manuellement : $backup" }
