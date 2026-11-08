[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$PackageDirectory,
    [Parameter(Mandatory)][string]$EvidenceDirectory,
    [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$TrustedPolicyKeySha256,
    [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{40}$')][string]$TrustedCodeSignerThumbprint
)
$ErrorActionPreference='Stop'
if ($env:COMPUTERNAME -ne 'WIN-A23GHFAEL9P') { throw 'Recette limitée à la VM serveur V212 autorisée.' }
$program='C:\Program Files\KermariaVPN\L3RelayActive'
$data='C:\ProgramData\KermariaVPN\L3RelayActive'
$serviceName='KermariaVpnQuicL3Active'
$expectedImage='"'+(Join-Path $program 'Kermaria.QuicServiceL3Active.exe')+'"'
foreach ($path in @($PackageDirectory,$EvidenceDirectory,$program,$data)) {
    if ([IO.Path]::GetFullPath($path) -cne $path -or $path -notmatch '^[A-Za-z]:\\') { throw 'Chemin absolu local requis.' }
    for ($current=$path;$current;$current=[IO.Path]::GetDirectoryName($current)) {
        if ((Test-Path -LiteralPath $current) -and ((Get-Item -LiteralPath $current -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Chemin redirigé.' }
    }
}
if (-not $EvidenceDirectory.StartsWith('C:\LAB_ONLY\KermariaVPN\',[StringComparison]::OrdinalIgnoreCase) -or (Test-Path -LiteralPath $EvidenceDirectory)) { throw 'Nouveau dossier de recette LAB_ONLY requis.' }
$manifest=ConvertFrom-Json -InputObject (Get-Content -LiteralPath (Join-Path $PackageDirectory 'manifest.json') -Raw)
foreach ($entry in $manifest) {
    $file=[IO.Path]::GetFullPath((Join-Path $PackageDirectory $entry.Path))
    if (-not $file.StartsWith($PackageDirectory+'\',[StringComparison]::OrdinalIgnoreCase) -or (Get-FileHash -LiteralPath $file).Hash -ne $entry.SHA256) { throw 'Manifeste du candidat non conforme.' }
}
foreach ($name in @('Install.ps1','Uninstall.ps1','Admin.ps1','Kermaria.QuicServiceL3Active.exe','Kermaria.QuicServiceL3Active.dll','kvp-server-active.exe')) {
    $signature=Get-AuthenticodeSignature -LiteralPath (Join-Path $PackageDirectory $name)
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Thumbprint -ne $TrustedCodeSignerThumbprint) { throw 'Signature du candidat incorrecte.' }
}
$service=Get-CimInstance Win32_Service -Filter "Name='$serviceName'"
if (-not $service -or $service.StartName -ne 'LocalSystem' -or -not [string]::Equals($service.PathName,$expectedImage,[StringComparison]::OrdinalIgnoreCase)) { throw 'Propriété du relais existant non confirmée.' }
$config=Get-Content -LiteralPath (Join-Path $data 'service.json') -Raw|ConvertFrom-Json
if ($config.mode -cne 'ACTIVE_CANDIDATE' -or $config.schema -cne 'kermaria-quic-l3-active-v1' -or $config.organization -cne 'kvp-v12' -or (Get-FileHash (Join-Path $data 'kvp-server-active.exe')).Hash -ne $config.binarySha256 -or (Get-FileHash (Join-Path $data 'policy-public.bin')).Hash -ne $TrustedPolicyKeySha256) { throw 'Identité du provisionnement existant non confirmée.' }
New-Item -ItemType Directory -Path $EvidenceDirectory|Out-Null
& icacls.exe $EvidenceDirectory /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'|Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Protection du dossier de recette échouée.' }
function Save-Record([string]$Name,$Value) { $Value|ConvertTo-Json -Depth 10|Set-Content -LiteralPath (Join-Path $EvidenceDirectory $Name) -Encoding UTF8 }
function Public-Identity {
    @(foreach ($name in @('server.der','client-ca.der','policy-public.bin','journal-key.bin','server-key.der')) {
        [ordered]@{file=$name;sha256=(Get-FileHash -LiteralPath (Join-Path $data $name)).Hash}
    })
}
function Service-State { Get-CimInstance Win32_Service -Filter "Name='$serviceName'"|Select-Object Name,State,StartMode,StartName,PathName }
$identityBefore=Public-Identity
Save-Record 'before.json' @{utc=[DateTimeOffset]::UtcNow.ToString('o');service=(Service-State);identity=$identityBefore}
# Préserver intégralement l'ancienne pose corrigée ; aucun désinstallateur ancien,
# aucune suppression de données ou de dossier V2-11, aucun checkpoint.
$backup=Join-Path $EvidenceDirectory 'program-before'
if ([IO.Path]::GetFullPath($backup) -cne $backup -or -not $backup.StartsWith($EvidenceDirectory+'\',[StringComparison]::OrdinalIgnoreCase)) { throw 'Archive hors de la recette.' }
$controller=Get-Service -Name $serviceName
if ($controller.Status -ne 'Stopped') { Stop-Service $serviceName; $controller.WaitForStatus('Stopped',[TimeSpan]::FromSeconds(50)) }
$controller.Dispose()
Save-Record 'stopped-before-migration.json' @{utc=[DateTimeOffset]::UtcNow.ToString('o');service=(Service-State)}
& sc.exe delete $serviceName|Out-Null
if ($LASTEXITCODE -ne 0 -or (Get-CimInstance Win32_Service -Filter "Name='$serviceName'")) { throw 'Retrait SCM non confirmé ; aucune mutation de dossier.' }
Move-Item -LiteralPath $program -Destination $backup
Save-Record 'migration-preserved.json' @{utc=[DateTimeOffset]::UtcNow.ToString('o');archive=$backup;dataPreserved=(Test-Path -LiteralPath $data)}
& (Join-Path $PackageDirectory 'Install.ps1') -ReuseExistingData -TrustedPolicyKeySha256 $TrustedPolicyKeySha256 -TrustedCodeSignerThumbprint $TrustedCodeSignerThumbprint -LogPath (Join-Path $EvidenceDirectory 'install-1.jsonl')
Save-Record 'installed-1.json' @{utc=[DateTimeOffset]::UtcNow.ToString('o');service=(Service-State)}
# Exécuter la copie de recette : le programme installé peut alors être retiré
# sans conserver un handle ouvert sur son propre désinstallateur.
& (Join-Path $PackageDirectory 'Uninstall.ps1') -LogPath (Join-Path $EvidenceDirectory 'uninstall.jsonl')
if ((Get-CimInstance Win32_Service -Filter "Name='$serviceName'") -or (Test-Path -LiteralPath $program) -or -not (Test-Path -LiteralPath $data)) { throw 'État post-désinstallation non conforme.' }
$identityAfterUninstall=Public-Identity
if (($identityBefore|ConvertTo-Json -Compress) -cne ($identityAfterUninstall|ConvertTo-Json -Compress)) { throw 'Identités modifiées par la désinstallation.' }
Save-Record 'uninstalled.json' @{utc=[DateTimeOffset]::UtcNow.ToString('o');serviceAbsent=$true;programAbsent=$true;dataPreserved=$true;identitiesPreserved=$true}
& (Join-Path $PackageDirectory 'Install.ps1') -ReuseExistingData -TrustedPolicyKeySha256 $TrustedPolicyKeySha256 -TrustedCodeSignerThumbprint $TrustedCodeSignerThumbprint -LogPath (Join-Path $EvidenceDirectory 'install-2.jsonl')
Start-Service $serviceName
(Get-Service $serviceName).WaitForStatus('Running',[TimeSpan]::FromSeconds(30))
$identityAfter=Public-Identity
if (($identityBefore|ConvertTo-Json -Compress) -cne ($identityAfter|ConvertTo-Json -Compress)) { throw 'Identités modifiées par la réinstallation.' }
$result=[ordered]@{utc=[DateTimeOffset]::UtcNow.ToString('o');installed=$true;uninstalled=$true;reinstalled=$true;identitiesPreserved=$true;service=(Service-State);originalProgramPreserved=$backup;evidence=$EvidenceDirectory}
Save-Record 'final.json' $result
$result|ConvertTo-Json -Depth 5
