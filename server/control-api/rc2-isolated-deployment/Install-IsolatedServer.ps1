[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$BundleDirectory,
    [Parameter(Mandatory)][string]$ServiceConfiguration,
    [Parameter(Mandatory)][string]$UpdateConfiguration,
    [Parameter(Mandatory)][guid]$ExpectedSmbiosUuid
)
$ErrorActionPreference = 'Stop'
$settings = Get-Content -Raw -Encoding UTF8 -LiteralPath $ServiceConfiguration | ConvertFrom-Json
$update = Get-Content -Raw -Encoding UTF8 -LiteralPath $UpdateConfiguration | ConvertFrom-Json
if ($settings.schema -cne 'kermaria-control-service-v1' -or $settings.mode -cne 'LAB_ONLY' -or $settings.enableUpdateStore -ne $true -or $null -eq $settings.machine -or $settings.machine.mode -cne 'LAB_ONLY' -or $settings.organization -cne $update.organization -or $update.mode -cne 'LAB_ONLY') { throw 'Configuration LAB_ONLY incohérente.' }
if ($settings.port -ne 5090 -or $settings.machine.port -ne 5443 -or $settings.webOrigin -cne 'http://127.0.0.1:5090' -or $settings.machine.addresses -cne '10.253.10.1,10.253.20.1') { throw 'Ports ou adresses V2-12 incorrects.' }
$bundle = (Resolve-Path -LiteralPath $BundleDirectory).Path
& (Join-Path $bundle 'Test-IsolatedServer.ps1') -ExpectedSmbiosUuid $ExpectedSmbiosUuid -MachineAddress ($settings.machine.addresses.Split(',')) -MachinePort $settings.machine.port -AdminPort $settings.port -ServerCertificateSha256 $settings.machine.serverCertificateSha256 -RootCertificateSha256 $settings.machine.rootCertificateSha256 | Out-Null
$manifest = Get-Content -Raw -Encoding UTF8 -LiteralPath (Join-Path $bundle 'manifest.json') | ConvertFrom-Json
if ($manifest.scope -cne 'LAB_ONLY' -or @($manifest.files).Count -lt 2) { throw 'Manifeste invalide.' }
foreach ($entry in $manifest.files) {
    if ([IO.Path]::IsPathRooted($entry.path) -or $entry.path -match '(^|[\\/])\.\.([\\/]|$)') { throw 'Chemin du manifeste invalide.' }
    $file = Get-Item -LiteralPath (Join-Path $bundle $entry.path) -Force
    if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or $file.Length -ne $entry.length -or (Get-FileHash -Algorithm SHA256 -LiteralPath $file.FullName).Hash -cne $entry.sha256) { throw "Fichier du bundle invalide : $($entry.path)" }
}
$dev = Join-Path $env:ProgramData 'KermariaVPN\V212UpdateLabKvpV12'
$control = Join-Path $dev 'ControlApi'; $storage = Join-Path $dev 'Update'
$release = Join-Path $env:ProgramFiles 'KermariaVPN\RC2UpdateV212'
foreach ($path in @($control,$storage,$release)) { if (Test-Path -LiteralPath $path) { throw "Chemin déjà présent : $path" } }
$system = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$admin = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
function New-ProtectedDirectory([string]$path) {
    New-Item -ItemType Directory -Path $path | Out-Null
    $acl = Get-Acl -LiteralPath $path; $acl.SetAccessRuleProtection($true,$false); $acl.SetOwner($admin)
    foreach ($sid in @($system,$admin)) { $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,[Security.AccessControl.FileSystemRights]::FullControl,[Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit',[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow)) }
    Set-Acl -LiteralPath $path -AclObject $acl
}
foreach ($parent in @((Join-Path $env:ProgramData 'KermariaVPN'),$dev,(Join-Path $env:ProgramFiles 'KermariaVPN'))) { if (-not (Test-Path -LiteralPath $parent)) { New-ProtectedDirectory $parent } elseif (-not (Test-Path -LiteralPath $parent -PathType Container)) { throw "Parent invalide : $parent" } }
foreach ($path in @($control,(Join-Path $control 'audit'),$storage,(Join-Path $storage 'store'),$release)) { New-ProtectedDirectory $path }
Get-ChildItem -LiteralPath (Join-Path $bundle 'api') -Force | Copy-Item -Destination $release -Recurse -ErrorAction Stop
Copy-Item -LiteralPath $ServiceConfiguration -Destination (Join-Path $control 'service.json')
Copy-Item -LiteralPath $UpdateConfiguration -Destination (Join-Path $storage 'update-config.json')
New-Item -ItemType File -Path (Join-Path $control 'audit\api-audit.jsonl') | Out-Null
foreach ($path in @($control,$storage,$release)) { & icacls.exe (Join-Path $path '*') /reset /T /C | Out-Null; if ($LASTEXITCODE -ne 0) { throw 'ACL héritées non appliquées.' } }
$exe = Join-Path $release 'Kermaria.ControlApi.exe'
& $exe --initialize-update-store-v212
if ($LASTEXITCODE -ne 0) { throw 'Initialisation du stockage V2-12 échouée ; préserver les fichiers pour diagnostic.' }
$image = '"' + $exe + '" --service-lab-v212'
New-Service -Name 'KermariaVpnControlApiV212' -DisplayName 'Kermaria VPN Control API LAB_ONLY' -BinaryPathName $image -StartupType Automatic | Out-Null
Write-Output 'Service créé en démarrage automatique. Premier démarrage après contrôle des certificats et de la configuration.'
