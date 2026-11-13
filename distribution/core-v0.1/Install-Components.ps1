[CmdletBinding(SupportsShouldProcess=$true, ConfirmImpact='High')]
param(
    [Parameter(Mandatory)][ValidateSet('LAB_ONLY')][string]$Scope,
    [Parameter(Mandatory)][ValidateSet('serveur','client')][string]$Role,
    [Parameter(Mandatory)][string]$PackageDirectory,
    [Parameter(Mandatory)][string]$ExpectedManifestSha256,
    [Parameter(Mandatory)][string]$ExpectedComputerName,
    [Parameter(Mandatory)][string]$ExpectedGuestSmbiosUuid,
    [int]$ApiPort,
    [int]$EnginePort
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Install-Common.ps1')

Assert-LabHost $ExpectedComputerName $ExpectedGuestSmbiosUuid
if ($PackageDirectory -notmatch '^[A-Za-z]:\\') { throw 'Chemin de paquet local absolu requis.' }
Assert-PathAncestors $PackageDirectory
$package = (Resolve-Path -LiteralPath $PackageDirectory).Path.TrimEnd('\','/')
Assert-PathAncestors $package
$manifest = Assert-ManifestDigest $package $ExpectedManifestSha256 $Role
if ($manifest.version -cne 'v0.1.0-rc.1') { throw 'Version RC1 du paquet requise.' }
Assert-Runtimes $Role
if ($Role -eq 'serveur') {
    Assert-Ports @($ApiPort,$EnginePort)
} else {
    if ($ApiPort -ne 0 -or $EnginePort -ne 0) { throw 'Ports réservés au rôle serveur.' }
    Assert-ClientDriver
}

$root = Get-InstallRoot
$target = Join-Path $root $Role
if (Test-Path -LiteralPath $root) {
    Assert-RootOwner $root $ExpectedGuestSmbiosUuid
} else {
    Assert-PathAncestors (Split-Path -Parent $root)
}
if (Test-Path -LiteralPath $target) { throw 'Cible déjà présente : mise à niveau non prise en charge.' }
if (($package + '\').StartsWith($root + '\',[StringComparison]::OrdinalIgnoreCase)) { throw 'Paquet sous la cible interdit.' }
if ($Role -eq 'client') {
    $service = Get-CimInstance Win32_Service -Filter "Name='$script:LabServiceName'" -ErrorAction Stop
    if ($null -ne $service) { throw 'Service SCM déjà présent.' }
}

if (-not $PSCmdlet.ShouldProcess("$ExpectedComputerName / $ExpectedGuestSmbiosUuid / $target", 'Installer les composants LAB_ONLY')) { return }
$createdRoot = $false
$createdTarget = $false
$createdService = $false
$ownedEntries = @($manifest.files | ForEach-Object { [pscustomobject]@{ path=$_.path; sha256=([string]$_.sha256).ToLowerInvariant() } })
$ownedEntries += [pscustomobject]@{ path='manifest.json'; sha256=$ExpectedManifestSha256.ToLowerInvariant() }
try {
    if (-not (Test-Path -LiteralPath $root)) {
        New-Item -ItemType Directory -Path $root | Out-Null
        $createdRoot = $true
        Set-LabDirectoryAcl $root
        $rootState = [ordered]@{ schema=1; scope='LAB_ONLY'; guest_uuid=$ExpectedGuestSmbiosUuid }
        [IO.File]::WriteAllText((Join-Path $root '.kvp-lab-root.json'), ($rootState | ConvertTo-Json -Compress), [Text.UTF8Encoding]::new($false))
    }
    Assert-RootOwner $root $ExpectedGuestSmbiosUuid
    New-Item -ItemType Directory -Path $target | Out-Null
    $createdTarget = $true
    foreach ($entry in $manifest.files) {
        $relative = ([string]$entry.path).Replace('/','\')
        $destination = Join-Path $target $relative
        $parent = Split-Path -Parent $destination
        if (-not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
        Copy-Item -LiteralPath (Join-Path $package $relative) -Destination $destination
    }
    Copy-Item -LiteralPath (Join-Path $package 'manifest.json') -Destination (Join-Path $target 'manifest.json')
    $files = @($manifest.files | ForEach-Object { [ordered]@{ path=$_.path; sha256=$_.sha256 } })
    $files += [ordered]@{ path='manifest.json'; sha256=$ExpectedManifestSha256.ToLowerInvariant() }
    $state = [ordered]@{ schema=2; scope='LAB_ONLY'; role=$Role; guest_uuid=$ExpectedGuestSmbiosUuid; source_commit=$manifest.source_commit; manifest_sha256=$ExpectedManifestSha256.ToLowerInvariant(); files=$files }
    if ($Role -eq 'client') { $state.service_mode = '--service-lab-pilot' }
    [IO.File]::WriteAllText((Join-Path $target 'install-state.json'), ($state | ConvertTo-Json -Depth 8), [Text.UTF8Encoding]::new($false))
    $ownedEntries += [pscustomobject]@{ path='install-state.json'; sha256=(Get-FileHash -LiteralPath (Join-Path $target 'install-state.json') -Algorithm SHA256).Hash.ToLowerInvariant() }
    Assert-InstalledFiles $target $state
    if ($Role -eq 'client') {
        $exe = Join-Path $target 'agent\Kermaria.Agent.exe'
        New-Service -Name $script:LabServiceName -BinaryPathName ('"' + $exe + '" --service-lab-pilot') -DisplayName 'Kermaria VPN Agent LAB_ONLY' -StartupType Manual -ErrorAction Stop | Out-Null
        $createdService = $true
        & sc.exe sidtype $script:LabServiceName unrestricted | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Configuration SID SCM échouée.' }
        $actual = Get-CimInstance Win32_Service -Filter "Name='$script:LabServiceName'" -ErrorAction Stop
        Assert-ServiceOwnership $actual $exe '--service-lab-pilot'
        if ($actual.StartMode -ne 'Manual' -or $actual.State -ne 'Stopped') { throw 'État SCM inattendu.' }
    }
    Write-Host "Composants $Role copiés sur $ExpectedComputerName. Service client manuel, non démarré. VPN non qualifié."
} catch {
    $failure = $_
    $rollbackError = $null
    try {
        if ($Role -eq 'client' -and -not $createdService) {
            $possibleService = Get-CimInstance Win32_Service -Filter "Name='$script:LabServiceName'" -ErrorAction Stop
            if ($null -ne $possibleService) {
                Assert-ServiceOwnership $possibleService (Join-Path $target 'agent\Kermaria.Agent.exe') '--service-lab-pilot'
                $createdService = $true
            }
        }
        if ($createdService) {
            & sc.exe delete $script:LabServiceName | Out-Null
            if ($LASTEXITCODE -ne 0) { throw 'Rollback SCM échoué ; fichiers conservés.' }
        }
        if ($createdTarget) { Remove-OwnedTree $target $ownedEntries $true }
        if ($createdRoot) {
            $children = @(Get-ChildItem -LiteralPath $root -Force)
            if ($children.Count -eq 1 -and $children[0].Name -eq '.kvp-lab-root.json') {
                Assert-RootOwner $root $ExpectedGuestSmbiosUuid
                Remove-Item -LiteralPath (Join-Path $root '.kvp-lab-root.json') -Force
                [IO.Directory]::Delete($root, $false)
            }
        }
    } catch { $rollbackError = $_.Exception.Message }
    if ($rollbackError) { throw "Installation échouée : $($failure.Exception.Message) ; rollback incomplet : $rollbackError" }
    throw $failure
}
