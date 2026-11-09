param(
 [Parameter(Mandatory)][string]$OutputDirectory,
 [Parameter(Mandatory)][string]$WixExe,
 [Parameter(Mandatory)][string]$WintunDirectory,
 [switch]$AllowDirtyCandidate,
 [switch]$QualificationRebootLabOnly,
 [ValidateSet('ScheduleReboot','ForceReboot')][string]$QualificationRebootAction='ScheduleReboot',
 [ValidatePattern('^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$')][string]$ProductVersion = "0.6.0",
 [ValidateSet('ACTIVE_CANDIDATE_UPDATER_UNQUALIFIED','PREPRODUCTION_CANDIDATE')][string]$DeploymentScope='ACTIVE_CANDIDATE_UPDATER_UNQUALIFIED',
 [string]$CertificatePath,
 [switch]$CandidateRemoteSigning
)
$ErrorActionPreference = 'Stop'
if(-not $CandidateRemoteSigning -and -not $CertificatePath){throw 'Certificat de signature requis.'}
$numericVersion=[version]$ProductVersion
if($numericVersion.Major -gt 255 -or $numericVersion.Minor -gt 255 -or $numericVersion.Build -gt 65535){throw 'Version MSI hors limites Windows Installer.'}
if ($QualificationRebootLabOnly -and $DeploymentScope -ne 'ACTIVE_CANDIDATE_UPDATER_UNQUALIFIED') { throw 'La variante reboot est réservée au candidat LAB_ONLY non qualifié.' }
if (-not $QualificationRebootLabOnly -and $QualificationRebootAction -ne 'ScheduleReboot') { throw 'ForceReboot exige QualificationRebootLabOnly.' }
$root = (Resolve-Path (Join-Path $PSScriptRoot '../../..')).Path
$trackedChanges = @(& git -C $root status --porcelain --untracked-files=no)
if ($LASTEXITCODE -ne 0) { throw 'État Git inaccessible.' }
$untrackedPaths = @('windows/client/Kermaria.Agent', 'windows/client/Kermaria.ServiceHost', 'windows/client/Kermaria.L3Active.Client', 'windows/msi/active-l3', 'windows/client/Kermaria.Update', 'windows/client/Kermaria.Update.Service', 'windows/client/Kermaria.Update.ApplyLab', 'shared/Kermaria.NetworkAccess', 'shared/Kermaria.ServiceProtocol')
if ($QualificationRebootLabOnly) { $untrackedPaths += 'windows/msi/v213-reboot-tests' }
$untrackedProduct = @(& git -C $root ls-files --others --exclude-standard -- @untrackedPaths)
if ($LASTEXITCODE -ne 0) { throw 'Inventaire Git inaccessible.' }
if (($trackedChanges.Count -gt 0 -or $untrackedProduct.Count -gt 0) -and -not $AllowDirtyCandidate) { throw 'Sources suivies modifiées : construire un candidat explicite ou valider le commit avant le build final.' }
$wintun = (Resolve-Path $WintunDirectory).Path
$dll = Join-Path $wintun 'bin/amd64/wintun.dll'
$license = Join-Path $wintun 'LICENSE.txt'
if (-not (Select-String -Path (Join-Path $root 'windows/client/Kermaria.Agent/Program.cs') -SimpleMatch -Pattern '--service-tunnel')) { throw 'Entrée SCM active absente des sources.' }
if ((Get-FileHash $dll -Algorithm SHA256).Hash -ne 'E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE') { throw 'Empreinte Wintun incorrecte.' }
if ((Get-FileHash $license -Algorithm SHA256).Hash -ne '183ADAC21E7D96C508C8FD34D394B7B6708BC81564AD1BAD61AB66143A008CD2') { throw 'Licence Wintun incorrecte.' }
$wsig = Get-AuthenticodeSignature $dll
if ($wsig.Status -ne 'Valid' -or $wsig.SignerCertificate.Thumbprint -ne 'DF98E075A012ED8C86FBCF14854B8F9555CB3D45') { throw 'Signature Wintun non valide.' }
$output = [IO.Path]::GetFullPath($OutputDirectory)
if (Test-Path $output) { throw 'Répertoire de sortie neuf requis.' }
New-Item -ItemType Directory $output | Out-Null
$payload = Join-Path $output 'payload'
& dotnet publish (Join-Path $root 'windows/client/Kermaria.L3Active.Client/Kermaria.L3Active.Client.csproj') -c Release -r win-x64 --self-contained true -p:Version=$ProductVersion -p:FileVersion="1.$ProductVersion" -p:AssemblyVersion="1.0.0.0" -o $payload
if ($LASTEXITCODE -ne 0) { throw 'Publication WPF échouée.' }
& dotnet publish (Join-Path $root 'windows/client/Kermaria.ServiceHost/Kermaria.ServiceHost.csproj') -c Release -r win-x64 --self-contained true -p:Version=$ProductVersion -p:FileVersion="1.$ProductVersion" -p:AssemblyVersion="1.0.0.0" -o (Join-Path $payload 'host')
if ($LASTEXITCODE -ne 0) { throw 'Publication ServiceHost échouée.' }
& dotnet publish (Join-Path $root 'windows/client/Kermaria.Agent/Kermaria.Agent.csproj') -c Release -r win-x64 --self-contained true -p:Version=$ProductVersion -p:FileVersion="1.$ProductVersion" -p:AssemblyVersion="1.0.0.0" -o (Join-Path $payload 'service')
if ($LASTEXITCODE -ne 0) { throw 'Publication du service actif échouée.' }
& dotnet publish (Join-Path $root 'windows/client/Kermaria.Update.Service/Kermaria.Update.Service.csproj') -c Release -r win-x64 --self-contained true -p:Version=$ProductVersion -p:FileVersion="1.$ProductVersion" -p:AssemblyVersion="1.0.0.0" -o (Join-Path $payload 'updater')
if ($LASTEXITCODE -ne 0) { throw 'Publication updater échouée.' }
& dotnet publish (Join-Path $root 'windows/client/Kermaria.Update.ApplyLab/Kermaria.Update.ApplyLab.csproj') -c Release -r win-x64 --self-contained true -p:Version=$ProductVersion -p:FileVersion="1.$ProductVersion" -p:AssemblyVersion="1.0.0.0" -o (Join-Path $payload 'updater/ApplyLabHelper')
if ($LASTEXITCODE -ne 0) { throw 'Publication helper échouée.' }
Copy-Item $dll (Join-Path $payload 'service/wintun.dll')
Copy-Item $license (Join-Path $payload 'service/Wintun-LICENSE.txt')
$sign = Join-Path $root 'server/control-api/prod-standby-package/Sign-Artifacts.ps1'
$owned = @((Join-Path $payload 'Kermaria.L3Active.Client.exe'), (Join-Path $payload 'Kermaria.L3Active.Client.dll'), (Join-Path $payload 'service/Kermaria.Agent.exe'), (Join-Path $payload 'service/Kermaria.Agent.dll'), (Join-Path $payload 'updater/Kermaria.Update.Service.exe'), (Join-Path $payload 'updater/Kermaria.Update.Service.dll'), (Join-Path $payload 'updater/Kermaria.Update.dll'), (Join-Path $payload 'updater/ApplyLabHelper/Kermaria.Update.ApplyLab.exe'), (Join-Path $payload 'updater/ApplyLabHelper/Kermaria.Update.ApplyLab.dll'), (Join-Path $payload 'updater/ApplyLabHelper/Kermaria.Update.dll'))
$owned+=@(Get-ChildItem -LiteralPath $payload -Recurse -File | Where-Object { ($_.Name -like 'Kermaria.*.dll' -or $_.Name -like 'Kermaria.*.exe') } | Select-Object -ExpandProperty FullName)
$owned+=@(Get-ChildItem -LiteralPath $payload -Recurse -File -Filter 'Kermaria.Crl.dll'|Select-Object -ExpandProperty FullName)
$owned+=@(Get-ChildItem -LiteralPath $payload -Recurse -File -Filter 'Kermaria.NetworkAccess.dll'|Select-Object -ExpandProperty FullName)
$owned = @($owned | Select-Object -Unique)
foreach($path in $owned){if([version]([Diagnostics.FileVersionInfo]::GetVersionInfo($path).FileVersion) -ne [version]("1.$ProductVersion")){throw 'Version de fichier non conforme à la convention croissante ; paquet refusé.'}}
if($CandidateRemoteSigning){& (Join-Path $root 'lab/v2-13/Invoke-CandidateSigning.ps1') -RootDirectory $payload -ArtifactPath $owned|Out-Null}
else{& $sign -CertificatePath $CertificatePath -ArtifactPath $owned|Out-Null}
& (Join-Path $root 'windows/client/Kermaria.Update.ApplyLab/New-HelperManifest.ps1') -PublishDirectory (Join-Path $payload 'updater/ApplyLabHelper')
& python (Join-Path $PSScriptRoot 'payload.py') $payload (Join-Path $output 'Payload.wxs')
if ($LASTEXITCODE -ne 0) { throw 'Inventaire WiX échoué.' }
$packageWxs = Join-Path $PSScriptRoot 'Package.wxs'
$rebootInclude = $null
$msiName = "Kermaria-VPN-$ProductVersion.msi"
if ($QualificationRebootLabOnly) {
    $rebootDir = Join-Path $root 'windows/msi/v213-reboot-tests'
    $rebootInclude = Join-Path $rebootDir ("Client{0}.wxi" -f $QualificationRebootAction)
    $packageWxs = Join-Path $output 'Package.Qualification.wxs'
    & (Join-Path $rebootDir 'New-ClientQualificationWxs.ps1') -OriginalPackagePath (Join-Path $PSScriptRoot 'Package.wxs') -OutputPath $packageWxs
    $msiName = "Kermaria-VPN-Client-L3-Active-Qualification-$QualificationRebootAction-LAB_ONLY-$ProductVersion.msi"
}
$msi = Join-Path $output $msiName
$wixArgs = @('build', $packageWxs, (Join-Path $PSScriptRoot 'ActiveWizard.wxs'), (Join-Path $output 'Payload.wxs'), '-ext', 'WixToolset.UI.wixext', '-loc', (Join-Path $root 'windows/msi/prod-standby/fr-FR.wxl'), '-culture', 'fr-FR', '-arch', 'x64', '-d', "MsiVersion=$ProductVersion", '-d', "PayloadDir=$payload", '-d', "UiAssetDirectory=$(Join-Path $root 'windows/msi/prod-standby/assets')")
if ($QualificationRebootLabOnly) { $wixArgs += @('-d', "V213RebootInclude=$rebootInclude") }
$wixArgs += @('-o', $msi)
& $WixExe @wixArgs
if ($LASTEXITCODE -ne 0) { throw 'Compilation MSI échouée.' }
if($CandidateRemoteSigning){
    & (Join-Path $root 'lab/v2-13/Invoke-CandidateSigning.ps1') -RootDirectory $output -ArtifactPath @($msi)|Out-Null
    $cert=[pscustomobject]@{Thumbprint='9D8998402356D0CA68ADFD4A3BF4738328B2E5F4'}
}else{
    $cert=Get-Item -LiteralPath $CertificatePath
    $sig=Set-AuthenticodeSignature -LiteralPath $msi -Certificate $cert -HashAlgorithm SHA256
    if($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Thumbprint -ne $cert.Thumbprint){throw 'Signature MSI invalide.'}
}
$sourcePaths = @('windows/client/Kermaria.Agent', 'windows/client/Kermaria.ServiceHost', 'windows/client/Kermaria.L3Active.Client', 'windows/msi/active-l3', 'windows/client/Kermaria.Update', 'windows/client/Kermaria.Update.Service', 'windows/client/Kermaria.Update.ApplyLab')
if ($QualificationRebootLabOnly) { $sourcePaths += 'windows/msi/v213-reboot-tests' }
$sourcePaths+=@('server/pki/Kermaria.Crl','shared/Kermaria.NetworkAccess', 'shared/Kermaria.ServiceProtocol')
$sourceFiles = @($sourcePaths | ForEach-Object { Get-ChildItem (Join-Path $root $_) -Recurse -File | Where-Object { $_.FullName -notmatch '[\\/](bin|obj|__pycache__)[\\/]' } } | Sort-Object FullName | ForEach-Object { [ordered]@{ path=[IO.Path]::GetRelativePath($root,$_.FullName).Replace('\','/'); sha256=(Get-FileHash $_.FullName -Algorithm SHA256).Hash } })
$files = @(Get-ChildItem $payload -Recurse -File | Sort-Object FullName | ForEach-Object { [ordered]@{ path=[IO.Path]::GetRelativePath($payload,$_.FullName).Replace('\','/'); sha256=(Get-FileHash $_.FullName -Algorithm SHA256).Hash } })
$qualification = if ($QualificationRebootLabOnly) { [ordered]@{ scope='LAB_ONLY'; scenario=$QualificationRebootAction; include_sha256=(Get-FileHash -LiteralPath $rebootInclude -Algorithm SHA256).Hash; generated_package_sha256=(Get-FileHash -LiteralPath $packageWxs -Algorithm SHA256).Hash } } else { $null }
[ordered]@{ schema=1; scope=$DeploymentScope; product_version=$ProductVersion; qualification_reboot=$qualification; source_commit=(& git -C $root rev-parse HEAD); source_worktree_dirty=(($trackedChanges.Count -gt 0) -or ($untrackedProduct.Count -gt 0)); tracked_source_dirty=($trackedChanges.Count -gt 0); source_files=$sourceFiles; msi=[IO.Path]::GetFileName($msi); msi_sha256=(Get-FileHash $msi -Algorithm SHA256).Hash; signer=$cert.Thumbprint; files=$files } | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $output 'manifest.json') -Encoding utf8
