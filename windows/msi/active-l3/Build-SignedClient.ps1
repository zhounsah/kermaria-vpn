param(
 [Parameter(Mandatory)][string]$OutputDirectory,
 [Parameter(Mandatory)][string]$WixExe,
 [Parameter(Mandatory)][string]$WintunDirectory,
 [string]$WireGuardSdkDirectory,
 [switch]$LabOnly,
 [switch]$OpenVpnCommunityCandidate,
 [switch]$AllowDirtyCandidate,
 [switch]$QualificationRebootLabOnly,
 [ValidateSet('ScheduleReboot','ForceReboot')][string]$QualificationRebootAction='ScheduleReboot',
 [ValidatePattern('^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$')][string]$ProductVersion = "0.6.1",
 [ValidateSet('ACTIVE_CANDIDATE_UPDATER_UNQUALIFIED','PREPRODUCTION_CANDIDATE')][string]$DeploymentScope='ACTIVE_CANDIDATE_UPDATER_UNQUALIFIED',
 [Parameter(Mandatory)][string]$CertificatePath,
 [string]$ArtifactsDirectory,
 [switch]$CandidateRemoteSigning
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'OpenVpnCandidate.ps1')
Assert-OpenVpnPackagingMode -Candidate:$OpenVpnCommunityCandidate -LabOnly:$LabOnly -Reboot:$QualificationRebootLabOnly -Scope $DeploymentScope
if ($CandidateRemoteSigning) { throw 'Remote signing is unavailable; an explicit owner signing certificate is required.' }
if ($CertificatePath -notmatch '^Cert:\\(CurrentUser|LocalMachine)\\My\\[A-Fa-f0-9]{40}$') { throw 'An explicit code signing certificate in a Windows personal store is required.' }
if ($LabOnly -and ($CandidateRemoteSigning -or $DeploymentScope -ne 'ACTIVE_CANDIDATE_UPDATER_UNQUALIFIED')) { throw 'Le candidat LAB exige une signature locale et un scope non qualifié.' }
if(-not $CandidateRemoteSigning -and -not $CertificatePath){throw 'Certificat de signature requis.'}
$numericVersion=[version]$ProductVersion
if($numericVersion.Major -gt 255 -or $numericVersion.Minor -gt 255 -or $numericVersion.Build -gt 65535){throw 'Version MSI hors limites Windows Installer.'}
if ($QualificationRebootLabOnly -and $DeploymentScope -ne 'ACTIVE_CANDIDATE_UPDATER_UNQUALIFIED') { throw 'La variante reboot est réservée au candidat LAB_ONLY non qualifié.' }
if (-not $QualificationRebootLabOnly -and $QualificationRebootAction -ne 'ScheduleReboot') { throw 'ForceReboot exige QualificationRebootLabOnly.' }
$root = (Resolve-Path (Join-Path $PSScriptRoot '../../..')).Path
$sourcePaths = @('windows/client/Kermaria.Agent', 'windows/client/Kermaria.NativeVpn', 'windows/client/Kermaria.ServiceHost', 'windows/client/Kermaria.L3Active.Client', 'windows/msi/active-l3', 'windows/msi/prod-standby/assets', 'windows/msi/prod-standby/fr-FR.wxl', 'windows/client/Kermaria.Update', 'windows/client/Kermaria.Update.Service', 'windows/client/Kermaria.Update.ApplyLab', 'server/pki/Kermaria.Crl','shared/Kermaria.NetworkAccess', 'shared/Kermaria.ManagedAdapters', 'shared/Kermaria.ServiceProtocol', 'shared/packaging/Test-LabEdition.ps1', 'server/control-api/prod-standby-package/Sign-Artifacts.ps1')
if ($OpenVpnCommunityCandidate) { $sourcePaths += @('Directory.Build.props', 'crates/kvp-openvpn', 'crates/kvp-openvpn-readonly', 'crates/kvp-policy') }
if ($QualificationRebootLabOnly) { $sourcePaths += 'windows/msi/v213-reboot-tests' }
function Get-SourceInventory { @($sourcePaths | ForEach-Object { $item = Get-Item -LiteralPath (Join-Path $root $_); if ($item.PSIsContainer) { Get-ChildItem -LiteralPath $item.FullName -Recurse -File } else { $item } } | Where-Object { $_.FullName -notmatch '[\\/](target|obj|__pycache__)[\\/]' -and ($_.FullName -notmatch '[\\/]bin[\\/]' -or $_.FullName -match '[\\/]src[\\/]bin[\\/]') } | Sort-Object FullName | ForEach-Object { [ordered]@{ path=[IO.Path]::GetRelativePath($root,$_.FullName).Replace('\','/'); sha256=(Get-FileHash $_.FullName -Algorithm SHA256).Hash } }) }
$initialCommit = (& git -C $root rev-parse HEAD)
$initialSources = @(Get-SourceInventory)
$trackedChanges = @(& git -C $root status --porcelain --untracked-files=no)
if ($LASTEXITCODE -ne 0) { throw 'État Git inaccessible.' }
$untrackedPaths = @('windows/client/Kermaria.Agent', 'windows/client/Kermaria.NativeVpn', 'windows/client/Kermaria.ServiceHost', 'windows/client/Kermaria.L3Active.Client', 'windows/msi/active-l3', 'windows/client/Kermaria.Update', 'windows/client/Kermaria.Update.Service', 'windows/client/Kermaria.Update.ApplyLab', 'shared/Kermaria.NetworkAccess', 'shared/Kermaria.ServiceProtocol')
if ($OpenVpnCommunityCandidate) { $untrackedPaths += @('crates/kvp-openvpn', 'crates/kvp-openvpn-readonly', 'crates/kvp-policy') }
if ($QualificationRebootLabOnly) { $untrackedPaths += 'windows/msi/v213-reboot-tests' }
$untrackedProduct = @(& git -C $root ls-files --others --exclude-standard -- @untrackedPaths)
if ($LASTEXITCODE -ne 0) { throw 'Inventaire Git inaccessible.' }
if (($trackedChanges.Count -gt 0 -or $untrackedProduct.Count -gt 0) -and -not $AllowDirtyCandidate) { throw 'Sources suivies modifiées : construire un candidat explicite ou valider le commit avant le build final.' }
Test-OpenVpnCompilationMode -Root $root -Candidate:$OpenVpnCommunityCandidate
$wintun = (Resolve-Path $WintunDirectory).Path
$dll = Join-Path $wintun 'bin/amd64/wintun.dll'
$license = Join-Path $wintun 'LICENSE.txt'
if (-not (Select-String -Path (Join-Path $root 'windows/client/Kermaria.Agent/Program.cs') -SimpleMatch -Pattern '--service-tunnel')) { throw 'Entrée SCM active absente des sources.' }
if ((Get-FileHash $dll -Algorithm SHA256).Hash -ne 'E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE') { throw 'Empreinte Wintun incorrecte.' }
if ((Get-FileHash $license -Algorithm SHA256).Hash -ne '183ADAC21E7D96C508C8FD34D394B7B6708BC81564AD1BAD61AB66143A008CD2') { throw 'Licence Wintun incorrecte.' }
$wsig = Get-AuthenticodeSignature $dll
if ($wsig.Status -ne 'Valid' -or $wsig.SignerCertificate.Thumbprint -ne 'DF98E075A012ED8C86FBCF14854B8F9555CB3D45') { throw 'Signature Wintun non valide.' }
if (-not $WireGuardSdkDirectory) { throw 'SDK WireGuardNT explicite requis pour inclure le moteur natif.' }
$wgSdk = (Resolve-Path -LiteralPath $WireGuardSdkDirectory).Path
$wgDll = Join-Path $wgSdk 'bin/amd64/wireguard.dll'
$wgLicense = Join-Path $wgSdk 'LICENSE.txt'
if ((Get-FileHash -LiteralPath $wgDll -Algorithm SHA256).Hash -ne 'B1B85E072C45D81358BE29D94C599DC76652F912BE8C0F0A41E2D5D89A6461D3') { throw 'Empreinte WireGuardNT incorrecte.' }
if ((Get-FileHash -LiteralPath $wgLicense -Algorithm SHA256).Hash -ne '899D95154986F755D02FEA5DA6781C6054C83F8B1D32BF28EADEB9FBCE0E9003') { throw 'Licence WireGuardNT SDK 1.1 incorrecte.' }
$wgSig = Get-AuthenticodeSignature -LiteralPath $wgDll
if ($wgSig.Status -ne 'Valid' -or $wgSig.SignerCertificate.Thumbprint -ne '1B3AFA5E2A76BB51F00020002DCCADB165689C33' -or $wgSig.SignerCertificate.Subject -notmatch '(^|, )CN=WireGuard LLC(,|$)') { throw 'Signature WireGuard LLC non valide.' }
$output = [IO.Path]::GetFullPath($OutputDirectory)
if (Test-Path $output) { throw 'Répertoire de sortie neuf requis.' }
New-Item -ItemType Directory $output | Out-Null
$payload = Join-Path $output 'payload'
if ($ArtifactsDirectory) { $artifacts = [IO.Path]::GetFullPath($ArtifactsDirectory); if (Test-Path $artifacts) { throw 'Répertoire artifacts neuf requis.' }; $publishArgs = @('--artifacts-path', $artifacts, '-p:UseSharedCompilation=false') } else { $publishArgs = @('-p:UseSharedCompilation=false') }
$publishArgs += if ($OpenVpnCommunityCandidate) { '-p:KermariaOpenVpnCommunityCandidate=true' } else { '-p:KermariaOpenVpnCommunityCandidate=false' }
& dotnet publish (Join-Path $root 'windows/client/Kermaria.L3Active.Client/Kermaria.L3Active.Client.csproj') -c Release -r win-x64 --self-contained true -p:Version=$ProductVersion -p:FileVersion="1.$ProductVersion" -p:AssemblyVersion="1.0.0.0" @publishArgs -o $payload
if ($LASTEXITCODE -ne 0) { throw 'Publication WPF échouée.' }
& dotnet publish (Join-Path $root 'windows/client/Kermaria.ServiceHost/Kermaria.ServiceHost.csproj') -c Release -r win-x64 --self-contained true -p:Version=$ProductVersion -p:FileVersion="1.$ProductVersion" -p:AssemblyVersion="1.0.0.0" @publishArgs -o (Join-Path $payload 'host')
if ($LASTEXITCODE -ne 0) { throw 'Publication ServiceHost échouée.' }
& dotnet publish (Join-Path $root 'windows/client/Kermaria.Agent/Kermaria.Agent.csproj') -c Release -r win-x64 --self-contained true -p:Version=$ProductVersion -p:FileVersion="1.$ProductVersion" -p:AssemblyVersion="1.0.0.0" @publishArgs -o (Join-Path $payload 'service')
if ($LASTEXITCODE -ne 0) { throw 'Publication du service actif échouée.' }
& dotnet publish (Join-Path $root 'windows/client/Kermaria.Update.Service/Kermaria.Update.Service.csproj') -c Release -r win-x64 --self-contained true -p:Version=$ProductVersion -p:FileVersion="1.$ProductVersion" -p:AssemblyVersion="1.0.0.0" @publishArgs -o (Join-Path $payload 'updater')
if ($LASTEXITCODE -ne 0) { throw 'Publication updater échouée.' }
& dotnet publish (Join-Path $root 'windows/client/Kermaria.Update.ApplyLab/Kermaria.Update.ApplyLab.csproj') -c Release -r win-x64 --self-contained true -p:Version=$ProductVersion -p:FileVersion="1.$ProductVersion" -p:AssemblyVersion="1.0.0.0" @publishArgs -o (Join-Path $payload 'updater/ApplyLabHelper')
if ($LASTEXITCODE -ne 0) { throw 'Publication helper échouée.' }
Copy-Item $dll (Join-Path $payload 'service/wintun.dll')
Copy-Item $license (Join-Path $payload 'service/Wintun-LICENSE.txt')
$managedRasScript = Join-Path $payload 'service/Provisionner-Pbk-Managed.ps1'
Copy-Item -LiteralPath (Join-Path $root 'windows/client/Kermaria.NativeVpn/Ras/Provisionner-Pbk-Managed.ps1') -Destination $managedRasScript
Copy-Item -LiteralPath $wgDll -Destination (Join-Path $payload 'service/wireguard.dll')
Copy-Item -LiteralPath $wgLicense -Destination (Join-Path $payload 'service/WireGuardNT-LICENSE.txt')
if (-not (Test-Path -LiteralPath (Join-Path $payload 'service/Kermaria.NativeVpn.dll') -PathType Leaf)) { throw 'Moteurs natifs .NET absents du service.' }
$openVpnBuild = $null
if ($OpenVpnCommunityCandidate) { $openVpnBuild = Build-OpenVpnCandidateWorker -Root $root -Output $output -Payload $payload }
if (@(Get-ChildItem -LiteralPath $payload -Recurse -File | Where-Object { $_.Name -match 'NativeLab|LAB_ONLY|\.(pfx|p12|key|pem)$|(^|[-_])private([-_.]|$)' }).Count -gt 0) { throw 'Artefact de laboratoire ou clé interdite dans le paquet.' }
$sign = Join-Path $root 'server/control-api/prod-standby-package/Sign-Artifacts.ps1'
$owned = @((Join-Path $payload 'Kermaria.L3Active.Client.exe'), (Join-Path $payload 'Kermaria.L3Active.Client.dll'), (Join-Path $payload 'service/Kermaria.Agent.exe'), (Join-Path $payload 'service/Kermaria.Agent.dll'), (Join-Path $payload 'updater/Kermaria.Update.Service.exe'), (Join-Path $payload 'updater/Kermaria.Update.Service.dll'), (Join-Path $payload 'updater/Kermaria.Update.dll'), (Join-Path $payload 'updater/ApplyLabHelper/Kermaria.Update.ApplyLab.exe'), (Join-Path $payload 'updater/ApplyLabHelper/Kermaria.Update.ApplyLab.dll'), (Join-Path $payload 'updater/ApplyLabHelper/Kermaria.Update.dll'))
$owned+=@(Get-ChildItem -LiteralPath $payload -Recurse -File | Where-Object { ($_.Name -like 'Kermaria.*.dll' -or $_.Name -like 'Kermaria.*.exe') } | Select-Object -ExpandProperty FullName)
$owned+=@(Get-ChildItem -LiteralPath $payload -Recurse -File -Filter 'Kermaria.Crl.dll'|Select-Object -ExpandProperty FullName)
$owned+=@(Get-ChildItem -LiteralPath $payload -Recurse -File -Filter 'Kermaria.NetworkAccess.dll'|Select-Object -ExpandProperty FullName)
$owned = @($owned | Select-Object -Unique)
foreach($path in $owned){if([version]([Diagnostics.FileVersionInfo]::GetVersionInfo($path).FileVersion) -ne [version]("1.$ProductVersion")){throw 'Version de fichier non conforme à la convention croissante ; paquet refusé.'}}
# Rust PE files need not have the managed FileVersion; Authenticode remains mandatory.
if ($OpenVpnCommunityCandidate) { $owned += (Join-Path $payload 'service/kvp-openvpn-client-worker.exe') }
$owned += $managedRasScript
& $sign -CertificatePath $CertificatePath -ArtifactPath $owned|Out-Null
& (Join-Path $root 'windows/client/Kermaria.Update.ApplyLab/New-HelperManifest.ps1') -PublishDirectory (Join-Path $payload 'updater/ApplyLabHelper')
& python (Join-Path $PSScriptRoot 'payload.py') $payload (Join-Path $output 'Payload.wxs')
if ($LASTEXITCODE -ne 0) { throw 'Inventaire WiX échoué.' }
$packageWxs = Join-Path $PSScriptRoot 'Package.wxs'
$rebootInclude = $null
$msiName = if ($LabOnly) { "Kermaria-VPN-Client-$ProductVersion-win-x64-LAB_ONLY.msi" } else { "Kermaria-VPN-$ProductVersion.msi" }
if ($OpenVpnCommunityCandidate) { $msiName = "Kermaria-VPN-Client-$ProductVersion-win-x64-LAB-OPENVPN.msi" }
if ($QualificationRebootLabOnly) {
    $rebootDir = Join-Path $root 'windows/msi/v213-reboot-tests'
    $rebootInclude = Join-Path $rebootDir ("Client{0}.wxi" -f $QualificationRebootAction)
    $packageWxs = Join-Path $output 'Package.Qualification.wxs'
    & (Join-Path $rebootDir 'New-ClientQualificationWxs.ps1') -OriginalPackagePath (Join-Path $PSScriptRoot 'Package.wxs') -OutputPath $packageWxs
    $msiName = "Kermaria-VPN-Client-L3-Active-Qualification-$QualificationRebootAction-LAB_ONLY-$ProductVersion.msi"
}
$msi = Join-Path $output $msiName
$wixArgs = @('build', $packageWxs, (Join-Path $PSScriptRoot 'ActiveWizard.wxs'), (Join-Path $output 'Payload.wxs'), '-ext', 'WixToolset.UI.wixext', '-loc', (Join-Path $root 'windows/msi/prod-standby/fr-FR.wxl'), '-culture', 'fr-FR', '-arch', 'x64', '-d', "MsiVersion=$ProductVersion", '-d', "PayloadDir=$payload", '-d', "UiAssetDirectory=$(Join-Path $root 'windows/msi/prod-standby/assets')")
if ($LabOnly) { $wixArgs += @('-d', $(if ($OpenVpnCommunityCandidate) { 'PackageName=Kermaria VPN LAB ONLY OPENVPN' } else { 'PackageName=Kermaria VPN LAB ONLY' })) }
if ($OpenVpnCommunityCandidate) { $wixArgs += @('-d', 'OpenVpnCommunityCandidate=1') }
if ($QualificationRebootLabOnly) { $wixArgs += @('-d', "V213RebootInclude=$rebootInclude") }
$wixArgs += @('-o', $msi)
& $WixExe @wixArgs
if ($LASTEXITCODE -ne 0) { throw 'Compilation MSI échouée.' }
if ($LabOnly -and -not $QualificationRebootLabOnly) {
 & python -B (Join-Path $PSScriptRoot 'Test-Ownership.py') $msi
 if ($LASTEXITCODE -ne 0) { throw 'Propriété MSI non conforme : paquet refusé.' }
}
$cert=Get-Item -LiteralPath $CertificatePath
$sig=Set-AuthenticodeSignature -LiteralPath $msi -Certificate $cert -HashAlgorithm SHA256
$verifiedMsi=Get-AuthenticodeSignature -LiteralPath $msi
if($sig.Status -ne 'Valid' -or $verifiedMsi.Status -ne 'Valid' -or $verifiedMsi.SignerCertificate.Thumbprint -ne $cert.Thumbprint){throw 'Signature MSI invalide.'}
$sourceFiles = @(Get-SourceInventory)
if ((& git -C $root rev-parse HEAD) -cne $initialCommit -or (($initialSources | ConvertTo-Json -Depth 4 -Compress) -cne ($sourceFiles | ConvertTo-Json -Depth 4 -Compress))) { throw 'Sources modifiées pendant la construction : candidat refusé.' }
$files = @(Get-ChildItem $payload -Recurse -File | Sort-Object FullName | ForEach-Object { [ordered]@{ path=[IO.Path]::GetRelativePath($payload,$_.FullName).Replace('\','/'); sha256=(Get-FileHash $_.FullName -Algorithm SHA256).Hash } })
$qualification = if ($QualificationRebootLabOnly) { [ordered]@{ scope='LAB_ONLY'; scenario=$QualificationRebootAction; include_sha256=(Get-FileHash -LiteralPath $rebootInclude -Algorithm SHA256).Hash; generated_package_sha256=(Get-FileHash -LiteralPath $packageWxs -Algorithm SHA256).Hash } } else { $null }
$buildManifest = [ordered]@{ schema=1; scope=$DeploymentScope; lab_only=[bool]$LabOnly; product_version=$ProductVersion; qualification_reboot=$qualification; source_commit=(& git -C $root rev-parse HEAD); source_worktree_dirty=(($trackedChanges.Count -gt 0) -or ($untrackedProduct.Count -gt 0)); tracked_source_dirty=($trackedChanges.Count -gt 0); source_files=$sourceFiles; msi=[IO.Path]::GetFileName($msi); msi_sha256=(Get-FileHash $msi -Algorithm SHA256).Hash; signer=$cert.Thumbprint; files=$files }
if ($OpenVpnCommunityCandidate) { $buildManifest['openvpn_community_candidate']=$true; $buildManifest['openvpn_worker']=$openVpnBuild; $buildManifest['distribution']='NOT_PUBLISHED' }
$buildManifest | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $output 'manifest.json') -Encoding utf8
if ($LabOnly -and -not $QualificationRebootLabOnly) {
 Copy-Item -LiteralPath (Join-Path $output 'manifest.json') -Destination (Join-Path $output 'build-manifest.json')
 $editionManifest = [ordered]@{ schema='kermaria-lab-edition-v1'; scope='LAB_ONLY_NOT_PUBLISHED'; edition='client'; version=$ProductVersion; targetOS='windows-11-x64'; sourceCommit=$initialCommit; sourceDirty=(($trackedChanges.Count -gt 0) -or ($untrackedProduct.Count -gt 0)); transportPrimary='tls_tcp'; tlsMinimum='1.3'; protocolAdmission='KVP3'; package=$msiName; packageSha256=(Get-FileHash $msi -Algorithm SHA256).Hash; buildManifest='build-manifest.json'; buildManifestSha256=(Get-FileHash (Join-Path $output 'build-manifest.json') -Algorithm SHA256).Hash; signerThumbprint=$cert.Thumbprint; customNdisDriverIncluded=$false; profile='NotDistributed'; prerequisites=@('Windows 11 x64', 'approved client profile and signed policy provisioned separately', 'TLS 1.3 endpoint and trusted certificates', 'native lifecycle and VPN qualification required'); nativeVpnQualified=$false; nativeMsiLifecycleQualified=$false; publicationPerformed=$false }
 if ($OpenVpnCommunityCandidate) { $editionManifest['openVpnCommunityCandidate']=$true }
 $editionManifest | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $output 'edition-manifest.json') -Encoding utf8
}

if ($LabOnly -and -not $QualificationRebootLabOnly) { & (Join-Path $PSScriptRoot 'Test-ClientEdition.ps1') -Directory $output -ExpectedVersion $ProductVersion -ExpectedCommit $initialCommit -OpenVpnCommunityCandidate:$OpenVpnCommunityCandidate }
