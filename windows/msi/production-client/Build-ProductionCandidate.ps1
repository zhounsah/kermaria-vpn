param(
 [Parameter(Mandatory)][string]$OutputDirectory,
 [Parameter(Mandatory)][string]$WixExe,
 [Parameter(Mandatory)][string]$WintunDirectory,
 [string]$WireGuardSdkDirectory,
 [Parameter(Mandatory)][ValidatePattern("^[0-9a-f]{40}$")][string]$SourceCommit,
 [switch]$LabOnly,
 [switch]$AllowDirtyCandidate,
 [switch]$QualificationRebootLabOnly,
 [ValidateSet('ScheduleReboot','ForceReboot')][string]$QualificationRebootAction='ScheduleReboot',
 [ValidatePattern('^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$')][string]$ProductVersion = "1.0.0",
 [ValidateSet('ACTIVE_CANDIDATE_UPDATER_UNQUALIFIED','PREPRODUCTION_CANDIDATE')][string]$DeploymentScope='ACTIVE_CANDIDATE_UPDATER_UNQUALIFIED',
 [Parameter(Mandatory)][string]$CertificatePath,
 [string]$ArtifactsDirectory,
 [switch]$CandidateRemoteSigning
)
$ErrorActionPreference = 'Stop'
if ($AllowDirtyCandidate -or $LabOnly -or $QualificationRebootLabOnly -or $CandidateRemoteSigning) { throw "Production candidate refuses dirty, LAB and remote signing options." }
if ($ProductVersion -ne "1.0.0") { throw "Only version 1.0.0 is authorized." }
if ($CertificatePath -notmatch '^Cert:\\(CurrentUser|LocalMachine)\\My\\[A-Fa-f0-9]{40}$') { throw 'An explicit code signing certificate in a Windows personal store is required.' }
if ($LabOnly -and ($CandidateRemoteSigning -or $DeploymentScope -ne 'ACTIVE_CANDIDATE_UPDATER_UNQUALIFIED')) { throw 'Le candidat LAB exige une signature locale et un scope non qualifié.' }
if(-not $CandidateRemoteSigning -and -not $CertificatePath){throw 'Certificat de signature requis.'}
$numericVersion=[version]$ProductVersion
if($numericVersion.Major -gt 255 -or $numericVersion.Minor -gt 255 -or $numericVersion.Build -gt 65535){throw 'Version MSI hors limites Windows Installer.'}
if ($QualificationRebootLabOnly -and $DeploymentScope -ne 'ACTIVE_CANDIDATE_UPDATER_UNQUALIFIED') { throw 'La variante reboot est réservée au candidat LAB_ONLY non qualifié.' }
if (-not $QualificationRebootLabOnly -and $QualificationRebootAction -ne 'ScheduleReboot') { throw 'ForceReboot exige QualificationRebootLabOnly.' }
$root = (Resolve-Path (Join-Path $PSScriptRoot '../../..')).Path
. (Join-Path $root 'shared/packaging/NeutralBuildEnvironment.ps1')
Set-KermariaNeutralBuildEnvironment -RepositoryRoot $root
$identityPath = Join-Path $root 'shared/packaging/product-identity.json'
$identity = Get-Content -LiteralPath $identityPath -Raw | ConvertFrom-Json
if ($identity.schema -cne 'kermaria-product-identity-v1' -or $identity.displayName -cne 'Kermaria VPN' -or $identity.version -cne $ProductVersion -or $null -ne $identity.tlsDataTcpPort -or $identity.automaticPortFallback -ne $false -or $identity.renamesInstalledInstances -ne $false) { throw 'Product identity contract mismatch or fixed TLS data port present; candidate refused.' }
$sourcePaths = @('windows/client/Kermaria.Agent', 'windows/client/Kermaria.NativeVpn', 'windows/client/Kermaria.ServiceHost', 'windows/client/Kermaria.L3Active.Client', 'windows/msi/production-client', 'shared/production-migration/Guard', 'windows/msi/prod-standby/assets', 'windows/msi/prod-standby/fr-FR.wxl', 'windows/client/Kermaria.Update', 'windows/client/Kermaria.Update.Service', 'server/pki/Kermaria.Crl','shared/Kermaria.NetworkAccess', 'shared/Kermaria.ManagedAdapters', 'shared/Kermaria.ServiceProtocol', 'shared/packaging/Test-LabEdition.ps1', 'server/control-api/prod-standby-package/Sign-Artifacts.ps1')
if ($QualificationRebootLabOnly) { $sourcePaths += 'windows/msi/v213-reboot-tests' }
$sourcePaths += 'shared/packaging/product-identity.json'
$sourcePaths += @('shared/Kermaria.Configuration','shared/packaging/NeutralBuildEnvironment.ps1','shared/packaging/audit_commercial_payload.py')
$sourcePaths += 'server/control-api/prod-standby-package/Common.ps1'
function Get-SourceInventory { @($sourcePaths | ForEach-Object { Get-ChildItem (Join-Path $root $_) -Recurse -File | Where-Object { $_.FullName -notmatch '[\\/](bin|obj|__pycache__)[\\/]' } } | Sort-Object FullName | ForEach-Object { [ordered]@{ path=[IO.Path]::GetRelativePath($root,$_.FullName).Replace('\','/'); sha256=(Get-FileHash $_.FullName -Algorithm SHA256).Hash } }) }
$initialCommit = (& git -C $root rev-parse HEAD)
if ($LASTEXITCODE -ne 0 -or $initialCommit -cne $SourceCommit) { throw "SourceCommit mismatch." }
$clean = @(& git -C $root status --porcelain --untracked-files=all)
if ($LASTEXITCODE -ne 0 -or $clean.Count -gt 0) { throw "Clean worktree required." }
# This source-contract check is a build prerequisite, not proof of runtime enforcement.
$guardSourcePath = Join-Path $root 'shared/production-migration/Guard/ProductionGuard.cs'
$guardSource = Get-Content -LiteralPath $guardSourcePath -Raw
if ($guardSource -notmatch '(?s)Gates\s*=\s*\[.*?"legacy_msi_retirement".*?\]' -or
    $guardSource -notmatch '(?s)name\s+is\s+[^\r\n]*"legacy_msi_retirement"[^\r\n]*[\r\n]+\s*if\s*\(gate\.GetProperty\("scope"\)\.GetString\(\)\s*!=\s*"native_isolated_clone"') {
    throw 'ProductionGuard missing mandatory native clone legacy_msi_retirement gate; build refused.'
}
$initialSources = @(Get-SourceInventory)
$trackedChanges = @(& git -C $root status --porcelain --untracked-files=no)
if ($LASTEXITCODE -ne 0) { throw 'État Git inaccessible.' }
$untrackedPaths = @('windows/client/Kermaria.Agent', 'windows/client/Kermaria.NativeVpn', 'windows/client/Kermaria.ServiceHost', 'windows/client/Kermaria.L3Active.Client', 'windows/msi/production-client', 'windows/client/Kermaria.Update', 'windows/client/Kermaria.Update.Service', 'shared/Kermaria.NetworkAccess', 'shared/Kermaria.ServiceProtocol')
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
if (-not $WireGuardSdkDirectory) { throw 'SDK WireGuardNT explicite requis pour inclure le moteur natif.' }
$wgSdk = (Resolve-Path -LiteralPath $WireGuardSdkDirectory).Path
$wgDll = Join-Path $wgSdk 'bin/amd64/wireguard.dll'
$wgLicense = Join-Path $wgSdk 'LICENSE.txt'
if ((Get-FileHash -LiteralPath $wgDll -Algorithm SHA256).Hash -ne 'B1B85E072C45D81358BE29D94C599DC76652F912BE8C0F0A41E2D5D89A6461D3') { throw 'Empreinte WireGuardNT incorrecte.' }
if ((Get-FileHash -LiteralPath $wgLicense -Algorithm SHA256).Hash -ne '899D95154986F755D02FEA5DA6781C6054C83F8B1D32BF28EADEB9FBCE0E9003') { throw 'Licence WireGuardNT SDK 1.1 incorrecte.' }
$wgSig = Get-AuthenticodeSignature -LiteralPath $wgDll
if ($wgSig.Status -ne 'Valid' -or $wgSig.SignerCertificate.Thumbprint -ne '1B3AFA5E2A76BB51F00020002DCCADB165689C33' -or $wgSig.SignerCertificate.Subject -notmatch '(^|, )CN=WireGuard LLC(,|$)') { throw 'Signature WireGuard LLC non valide.' }
$output = [IO.Path]::GetFullPath($OutputDirectory)
$allowed = [IO.Path]::GetFullPath((Join-Path $root ".codex/prod-client-20261114"))
if (-not $output.StartsWith($allowed + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) { throw "Output must be beneath project .codex/prod-client-20261114." }
if (-not $ArtifactsDirectory) { throw "ArtifactsDirectory required under project .codex/prod-client-20261114." }
$artpath = [IO.Path]::GetFullPath($ArtifactsDirectory)
if (-not $artpath.StartsWith($allowed + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) { throw "ArtifactsDirectory outside allowed project directory." }
$env:TEMP = $allowed; $env:TMP = $allowed
New-Item -ItemType Directory -Force -Path $allowed | Out-Null
if (Test-Path $output) { throw 'Répertoire de sortie neuf requis.' }
New-Item -ItemType Directory $output | Out-Null
$payload = Join-Path $output 'payload'
if ($ArtifactsDirectory) { $artifacts = [IO.Path]::GetFullPath($ArtifactsDirectory); if (Test-Path $artifacts) { throw 'Répertoire artifacts neuf requis.' }; $publishArgs = @('--artifacts-path', $artifacts, '-p:UseSharedCompilation=false') } else { $publishArgs = @('-p:UseSharedCompilation=false') }
& dotnet publish (Join-Path $root 'windows/client/Kermaria.L3Active.Client/Kermaria.L3Active.Client.csproj') -c Release -r win-x64 --self-contained true -p:Version=$ProductVersion -p:FileVersion="1.$ProductVersion" -p:AssemblyVersion="1.0.0.0" @publishArgs -o $payload
if ($LASTEXITCODE -ne 0) { throw 'Publication WPF échouée.' }
& dotnet publish (Join-Path $root 'windows/client/Kermaria.ServiceHost/Kermaria.ServiceHost.csproj') -c Release -r win-x64 --self-contained true -p:Version=$ProductVersion -p:FileVersion="1.$ProductVersion" -p:AssemblyVersion="1.0.0.0" @publishArgs -o (Join-Path $payload 'host')
if ($LASTEXITCODE -ne 0) { throw 'Publication ServiceHost échouée.' }
& dotnet publish (Join-Path $root 'windows/client/Kermaria.Agent/Kermaria.Agent.csproj') -c Release -r win-x64 --self-contained true -p:Version=$ProductVersion -p:FileVersion="1.$ProductVersion" -p:AssemblyVersion="1.0.0.0" @publishArgs -o (Join-Path $payload 'service')
if ($LASTEXITCODE -ne 0) { throw 'Publication du service actif échouée.' }
& dotnet publish (Join-Path $root 'windows/client/Kermaria.Update.Service/Kermaria.Update.Service.csproj') -c Release -r win-x64 --self-contained true -p:Version=$ProductVersion -p:FileVersion="1.$ProductVersion" -p:AssemblyVersion="1.0.0.0" @publishArgs -o (Join-Path $payload 'updater')
if ($LASTEXITCODE -ne 0) { throw 'Publication updater échouée.' }
$guardDirectory = Join-Path $output 'guard'
$guardProject = Join-Path $root 'shared/production-migration/Guard/Guard.csproj'
if (-not (Test-Path -LiteralPath $guardProject -PathType Leaf)) { throw 'ProductionGuard source missing.' }
& dotnet publish $guardProject -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:UseSharedCompilation=false @publishArgs -o $guardDirectory
if ($LASTEXITCODE -ne 0) { throw 'Publication du garde échouée.' }
$guardExe = Join-Path $guardDirectory 'Kermaria.ProductionGuard.exe'
if (-not (Test-Path -LiteralPath $guardExe -PathType Leaf)) { throw 'Exécutable autonome du garde absent.' }
Copy-Item $dll (Join-Path $payload 'service/wintun.dll')
Copy-Item $license (Join-Path $payload 'service/Wintun-LICENSE.txt')
Copy-Item -LiteralPath $identityPath -Destination (Join-Path $payload 'product-identity.json')
$managedRasScript = Join-Path $payload 'service/Provisionner-Pbk-Managed.ps1'
Copy-Item -LiteralPath (Join-Path $root 'windows/client/Kermaria.NativeVpn/Ras/Provisionner-Pbk-Managed.ps1') -Destination $managedRasScript
Copy-Item -LiteralPath $wgDll -Destination (Join-Path $payload 'service/wireguard.dll')
Copy-Item -LiteralPath $wgLicense -Destination (Join-Path $payload 'service/WireGuardNT-LICENSE.txt')
if (-not (Test-Path -LiteralPath (Join-Path $payload 'service/Kermaria.NativeVpn.dll') -PathType Leaf)) { throw 'Moteurs natifs .NET absents du service.' }
if (@(Get-ChildItem -LiteralPath $payload -Recurse -File | Where-Object { $_.Name -match 'NativeLab|LAB_ONLY|ApplyLab|\.(pfx|p12|key|pem)$|(^|[-_])private([-_.]|$)' }).Count -gt 0) { throw 'Artefact de laboratoire ou clé interdite dans le paquet.' }
$auditor=Join-Path $root 'shared/packaging/audit_commercial_payload.py'
& python -B $auditor $payload --report (Join-Path $output 'payload-neutrality-audit.json')
if($LASTEXITCODE -ne 0){throw 'Commercial payload known-value audit failed before signing.'}
& python -B $auditor $guardDirectory --report (Join-Path $output 'guard-neutrality-audit.json')
if($LASTEXITCODE -ne 0){throw 'Commercial guard known-value audit failed before signing.'}
$sign = Join-Path $root 'server/control-api/prod-standby-package/Sign-Artifacts.ps1'
$owned = @((Join-Path $payload 'Kermaria.L3Active.Client.exe'), (Join-Path $payload 'Kermaria.L3Active.Client.dll'), (Join-Path $payload 'service/Kermaria.Agent.exe'), (Join-Path $payload 'service/Kermaria.Agent.dll'), (Join-Path $payload 'updater/Kermaria.Update.Service.exe'), (Join-Path $payload 'updater/Kermaria.Update.Service.dll'), (Join-Path $payload 'updater/Kermaria.Update.dll'))
$owned+=@(Get-ChildItem -LiteralPath $payload -Recurse -File | Where-Object { ($_.Name -like 'Kermaria.*.dll' -or $_.Name -like 'Kermaria.*.exe') } | Select-Object -ExpandProperty FullName)
$owned+=@(Get-ChildItem -LiteralPath $payload -Recurse -File -Filter 'Kermaria.Crl.dll'|Select-Object -ExpandProperty FullName)
$owned+=@(Get-ChildItem -LiteralPath $payload -Recurse -File -Filter 'Kermaria.NetworkAccess.dll'|Select-Object -ExpandProperty FullName)
$owned = @($owned | Select-Object -Unique)
foreach($path in $owned){if([version]([Diagnostics.FileVersionInfo]::GetVersionInfo($path).FileVersion) -ne [version]("1.$ProductVersion")){throw 'Version de fichier non conforme à la convention croissante ; paquet refusé.'}}
$owned += $managedRasScript
$owned += $guardExe
& $sign -CertificatePath $CertificatePath -ArtifactPath $owned|Out-Null
& python (Join-Path $PSScriptRoot 'payload.py') $payload (Join-Path $output 'Payload.wxs')
if ($LASTEXITCODE -ne 0) { throw 'Inventaire WiX échoué.' }
$packageWxs = Join-Path $PSScriptRoot 'Package.wxs'
$rebootInclude = $null
$msiName = if ($LabOnly) { "Kermaria-VPN-Client-$ProductVersion-win-x64-LAB_ONLY.msi" } else { "Kermaria-VPN-Client-$ProductVersion-win-x64-PROD_CANDIDATE-NO_GO.msi" }
if ($QualificationRebootLabOnly) {
    $rebootDir = Join-Path $root 'windows/msi/v213-reboot-tests'
    $rebootInclude = Join-Path $rebootDir ("Client{0}.wxi" -f $QualificationRebootAction)
    $packageWxs = Join-Path $output 'Package.Qualification.wxs'
    & (Join-Path $rebootDir 'New-ClientQualificationWxs.ps1') -OriginalPackagePath (Join-Path $PSScriptRoot 'Package.wxs') -OutputPath $packageWxs
    $msiName = "Kermaria-VPN-Client-L3-Active-Qualification-$QualificationRebootAction-LAB_ONLY-$ProductVersion.msi"
}
$msi = Join-Path $output $msiName
$wixArgs = @('build', $packageWxs, (Join-Path $PSScriptRoot 'ActiveWizard.wxs'), (Join-Path $output 'Payload.wxs'), '-ext', 'WixToolset.UI.wixext', '-loc', (Join-Path $root 'windows/msi/prod-standby/fr-FR.wxl'), '-culture', 'fr-FR', '-arch', 'x64', '-d', "GuardExe=$guardExe", '-d', "MsiVersion=$ProductVersion", '-d', "PayloadDir=$payload", '-d', "UiAssetDirectory=$(Join-Path $root 'windows/msi/prod-standby/assets')")
$wixArgs += @('-d', "PackageName=$($identity.displayName)")
if ($QualificationRebootLabOnly) { $wixArgs += @('-d', "V213RebootInclude=$rebootInclude") }
$wixArgs += @('-o', $msi)
& $WixExe @wixArgs
if ($LASTEXITCODE -ne 0) { throw 'Compilation MSI échouée.' }
& python -B (Join-Path $PSScriptRoot 'Test-MsiTables.py') $msi
if ($LASTEXITCODE -ne 0) { throw 'Contrôle des tables MSI échoué.' }
if ($LabOnly -and -not $QualificationRebootLabOnly) {
 & python -B (Join-Path $PSScriptRoot 'Test-Ownership.py') $msi
 if ($LASTEXITCODE -ne 0) { throw 'Propriété MSI non conforme : paquet refusé.' }
}
$cert=Get-Item -LiteralPath $CertificatePath
$sig=Set-AuthenticodeSignature -LiteralPath $msi -Certificate $cert -HashAlgorithm SHA256
$verifiedMsi=Get-AuthenticodeSignature -LiteralPath $msi
if($sig.Status -ne 'Valid' -or $verifiedMsi.Status -ne 'Valid' -or $verifiedMsi.SignerCertificate.Thumbprint -ne $cert.Thumbprint){throw 'Signature MSI invalide.'}
$finalStatus = @(& git -C $root status --porcelain --untracked-files=all)
if ($LASTEXITCODE -ne 0 -or $finalStatus.Count -gt 0) { throw 'Worktree changed during build.' }
$sourceFiles = @(Get-SourceInventory)
if ((& git -C $root rev-parse HEAD) -cne $initialCommit -or (($initialSources | ConvertTo-Json -Depth 4 -Compress) -cne ($sourceFiles | ConvertTo-Json -Depth 4 -Compress))) { throw 'Sources modifiées pendant la construction : candidat refusé.' }
$files = @(Get-ChildItem $payload -Recurse -File | Sort-Object FullName | ForEach-Object { [ordered]@{ path=[IO.Path]::GetRelativePath($payload,$_.FullName).Replace('\','/'); sha256=(Get-FileHash $_.FullName -Algorithm SHA256).Hash } })
$qualification = if ($QualificationRebootLabOnly) { [ordered]@{ scope='LAB_ONLY'; scenario=$QualificationRebootAction; include_sha256=(Get-FileHash -LiteralPath $rebootInclude -Algorithm SHA256).Hash; generated_package_sha256=(Get-FileHash -LiteralPath $packageWxs -Algorithm SHA256).Hash } } else { $null }
[ordered]@{ schema=1; productName=$identity.displayName; installRoot=$identity.editions.client.installRoot; newDataRoot=$identity.editions.client.newDataRoot; existingDataRoots=$identity.existingDataRoots; scope='PROD_CANDIDATE'; CandidateShippingState='NO_GO'; lab_only=$false; legacy071ProductCode='{54EB92B8-570E-4DC5-B6F8-5502CD44014B}'; guard='Kermaria.ProductionGuard'; guardSha256=(Get-FileHash -LiteralPath $guardExe -Algorithm SHA256).Hash; updater='DISABLED_UNQUALIFIED'; installationAuthorization='RECEIPT_REQUIRED'; product_version=$ProductVersion; qualification_reboot=$qualification; source_commit=(& git -C $root rev-parse HEAD); source_worktree_dirty=(($trackedChanges.Count -gt 0) -or ($untrackedProduct.Count -gt 0)); tracked_source_dirty=($trackedChanges.Count -gt 0); source_files=$sourceFiles; msi=[IO.Path]::GetFileName($msi); msi_sha256=(Get-FileHash $msi -Algorithm SHA256).Hash; signer=$cert.Thumbprint; files=$files } | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $output 'manifest.json') -Encoding utf8
if ($LabOnly -and -not $QualificationRebootLabOnly) {
 Copy-Item -LiteralPath (Join-Path $output 'manifest.json') -Destination (Join-Path $output 'build-manifest.json')
 [ordered]@{ schema='kermaria-lab-edition-v1'; scope='LAB_ONLY_NOT_PUBLISHED'; edition='client'; version=$ProductVersion; targetOS='windows-11-x64'; sourceCommit=$initialCommit; sourceDirty=(($trackedChanges.Count -gt 0) -or ($untrackedProduct.Count -gt 0)); transportPrimary='tls_tcp'; tlsMinimum='1.3'; protocolAdmission='KVP3'; package=$msiName; packageSha256=(Get-FileHash $msi -Algorithm SHA256).Hash; buildManifest='build-manifest.json'; buildManifestSha256=(Get-FileHash (Join-Path $output 'build-manifest.json') -Algorithm SHA256).Hash; signerThumbprint=$cert.Thumbprint; customNdisDriverIncluded=$false; profile='NotDistributed'; prerequisites=@('Windows 11 x64', 'approved client profile and signed policy provisioned separately', 'TLS 1.3 endpoint and trusted certificates', 'native lifecycle and VPN qualification required'); nativeVpnQualified=$false; nativeMsiLifecycleQualified=$false; publicationPerformed=$false } | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $output 'edition-manifest.json') -Encoding utf8
}

if ($LabOnly -and -not $QualificationRebootLabOnly) { & (Join-Path $PSScriptRoot 'Test-ClientEdition.ps1') -Directory $output -ExpectedVersion $ProductVersion -ExpectedCommit $initialCommit }
