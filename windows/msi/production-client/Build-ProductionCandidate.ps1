param(
 [Parameter(Mandatory)][string]$OutputDirectory,
 [Parameter(Mandatory)][string]$WixExe,
 [Parameter(Mandatory)][string]$WintunDirectory,
 [string]$WireGuardSdkDirectory,
 [Parameter(Mandatory)][ValidatePattern("^[0-9a-f]{40}$")][string]$SourceCommit,
 [switch]$LabOnly,
 [switch]$OpenVpnCommunityCandidate,
 [switch]$AllowDirtyCandidate,
 [switch]$QualificationRebootLabOnly,
 [ValidateSet('ScheduleReboot','ForceReboot')][string]$QualificationRebootAction='ScheduleReboot',
 [ValidatePattern('^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$')][string]$ProductVersion = "1.0.2",
 [ValidateSet('ACTIVE_CANDIDATE_UPDATER_UNQUALIFIED','PREPRODUCTION_CANDIDATE')][string]$DeploymentScope='ACTIVE_CANDIDATE_UPDATER_UNQUALIFIED',
 [Parameter(Mandatory)][string]$CertificatePath,
 [string]$ArtifactsDirectory,
 [string]$SignTool,
 [switch]$CandidateRemoteSigning,
 [switch]$SkipTests
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'OpenVpnCandidate.ps1')
Assert-OpenVpnPackagingMode -Candidate:$OpenVpnCommunityCandidate -LabOnly:$LabOnly -SkipTests:$SkipTests -Reboot:$QualificationRebootLabOnly -Dirty:$AllowDirtyCandidate -Scope $DeploymentScope
function Get-SslLabSignToolArguments {
    param([string]$CertificatePath,[string]$Thumbprint,[string]$MsiPath)
    $result=@('sign','/fd','SHA256','/sha1',$Thumbprint,'/s','My')
    if($CertificatePath -match '(?i)^Cert:\\LocalMachine\\My\\'){ $result+='/sm' }
    $result+=$MsiPath
    return $result
}
if ($AllowDirtyCandidate -or $QualificationRebootLabOnly -or $CandidateRemoteSigning) { throw "Production candidate refuses dirty, reboot and remote signing options." }
function Assert-SslLabOptions {
    param([bool]$LabOnly,[bool]$SkipTests,[string]$ProductVersion,[string]$DeploymentScope,[string]$CertificatePath)
    if ($LabOnly -and ($SkipTests -or $ProductVersion -cnotin @('1.0.17','1.0.19') -or $DeploymentScope -cne 'ACTIVE_CANDIDATE_UPDATER_UNQUALIFIED' -or
        $CertificatePath -notmatch '(?i)^Cert:\\(CurrentUser|LocalMachine)\\My\\77931DA59EA5084AA8538C084B816C2CBFEEA034$')) { throw 'SSL LAB requires version 1.0.17 or 1.0.19, the owner-authorized certificate and all tests.' }
}
Assert-SslLabOptions -LabOnly $LabOnly.IsPresent -SkipTests $SkipTests.IsPresent -ProductVersion $ProductVersion -DeploymentScope $DeploymentScope -CertificatePath $CertificatePath
if ([version]$ProductVersion -lt [version]"1.0.0") { throw "A non-legacy product version is required." }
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
if ($identity.schema -cne 'kermaria-product-identity-v1' -or $identity.displayName -cne 'Kermaria VPN' -or $identity.version -cne "1.0.0" -or $null -ne $identity.tlsDataTcpPort -or $identity.automaticPortFallback -ne $false -or $identity.renamesInstalledInstances -ne $false) { throw 'Product identity contract mismatch or fixed TLS data port present; candidate refused.' }
$sourcePaths = @('Directory.Build.props','windows/client/Kermaria.Agent', 'windows/client/Kermaria.NativeVpn', 'windows/client/Kermaria.ServiceHost', 'windows/client/Kermaria.L3Active.Client', 'windows/msi/production-client', 'shared/production-migration/Guard', 'windows/msi/prod-standby/assets', 'windows/msi/prod-standby/fr-FR.wxl', 'windows/client/Kermaria.Update', 'windows/client/Kermaria.Update.Service', 'server/pki/Kermaria.Crl','shared/Kermaria.NetworkAccess', 'shared/Kermaria.ManagedAdapters', 'shared/Kermaria.ServiceProtocol', 'shared/packaging/Test-LabEdition.ps1', 'server/control-api/prod-standby-package/Sign-Artifacts.ps1')
if ($QualificationRebootLabOnly) { $sourcePaths += 'windows/msi/v213-reboot-tests' }
$sourcePaths += 'shared/packaging/product-identity.json'
$sourcePaths += @('shared/Kermaria.Configuration','shared/packaging/NeutralBuildEnvironment.ps1','shared/packaging/audit_commercial_payload.py')
$sourcePaths += 'server/control-api/prod-standby-package/Common.ps1'
function Get-SourceInventory { @($sourcePaths | ForEach-Object { $item=Get-Item -LiteralPath (Join-Path $root $_); if($item.PSIsContainer){Get-ChildItem -LiteralPath $item.FullName -Recurse -File}else{$item} } | Where-Object { $_.FullName -notmatch '[\\/](target|obj|__pycache__)[\\/]' -and ($_.FullName -notmatch '[\\/]bin[\\/]' -or $_.FullName -match '[\\/]src[\\/]bin[\\/]') } | Sort-Object FullName | ForEach-Object { [ordered]@{ path=[IO.Path]::GetRelativePath($root,$_.FullName).Replace('\','/'); sha256=(Get-FileHash $_.FullName -Algorithm SHA256).Hash } }) }
$sourcePaths += @('shared/packaging/SourceState.ps1','shared/WindowsBootIdentity.cs')
if ($LabOnly) { $sourcePaths += @('lab/ssl-vpn-p0/Build-LabClient.ps1','lab/ssl-vpn-p0/Test-LabClientMsi.py','lab/ssl-vpn-p0/AuditSignatureVerify.ps1','lab/ssl-vpn-p0/AuditSignatureTests.py','lab/ssl-vpn-p0/AuditDetachedSignatureVerify.ps1','lab/ssl-vpn-p0/AuditDetachedSignatureTests.py','server/control-api/prod-standby-package/CodeSigningCertificate.ps1') }
if ($OpenVpnCommunityCandidate) { $sourcePaths += @('crates/kvp-openvpn','crates/kvp-openvpn-readonly','crates/kvp-policy','shared/packaging/Test-OpenVpnMsiExtraction.py') }
. (Join-Path $root 'shared/packaging/SourceState.ps1')
if ($OpenVpnCommunityCandidate -and -not (Get-Command Get-KermariaSourceState).Parameters.ContainsKey('AllowDetachedMainCommit')) { throw 'SourceState ne prend pas en charge le checkout détaché strict du candidat OpenVPN.' }
function Get-BuildSourceState {
    if ($LabOnly) { Get-KermariaSslLabSourceState -RepositoryRoot $root -ExpectedCommit $SourceCommit -SourcePaths $sourcePaths }
    else {
        $state=Get-KermariaSourceState -RepositoryRoot $root -ExpectedCommit $SourceCommit -SourcePaths $sourcePaths -AllowDetachedMainCommit:$OpenVpnCommunityCandidate
        if ($OpenVpnCommunityCandidate -and $state.worktreeDirty -ne $false) { throw 'OpenVPN LAB requires a completely clean worktree.' }
        $state
    }
}
$initialCommit = (& git -C $root rev-parse HEAD).Trim()
$initialContext = Get-BuildSourceState
if ($LabOnly) {
    . (Join-Path $root 'server/control-api/prod-standby-package/CodeSigningCertificate.ps1')
    $labCertificate=Get-KermariaCodeSigningCertificate -CertificatePath $CertificatePath
    if ($labCertificate.Thumbprint -ine ($CertificatePath.Split('\')[-1])) { throw 'SSL LAB certificate thumbprint mismatch.' }
}
$initialSources = @(Get-SourceInventory)
Test-OpenVpnCompilationMode -Root $root -Candidate:$OpenVpnCommunityCandidate
$trackedChanges = @(); $untrackedProduct = @()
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
$allowed = [IO.Path]::GetFullPath((Join-Path $root ".codex/builds"))
if ($LabOnly) {
    $output=Assert-KermariaSslLabPath -RepositoryRoot $root -Path $OutputDirectory -Kind build -ProductVersion $ProductVersion
    $null=Assert-KermariaSslLabPath -RepositoryRoot $root -Path $ArtifactsDirectory -Kind build -ProductVersion $ProductVersion
    if (-not $SignTool -or -not (Test-Path -LiteralPath $SignTool -PathType Leaf)) { throw 'SSL LAB requires explicit Microsoft signtool.exe.' }
    $toolSignature=Get-AuthenticodeSignature -LiteralPath $SignTool
    if ($toolSignature.Status -ne 'Valid' -or $toolSignature.SignerCertificate.Subject -notmatch 'Microsoft') { throw 'SSL LAB signtool signature invalid.' }
}
if (-not $output.StartsWith($allowed + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) { throw "Output must be beneath project .codex/builds." }
if (-not $ArtifactsDirectory) { throw "ArtifactsDirectory required under project .codex/builds." }
$artpath = [IO.Path]::GetFullPath($ArtifactsDirectory)
if (-not $artpath.StartsWith($allowed + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) { throw "ArtifactsDirectory outside allowed project directory." }
$env:TEMP = $allowed; $env:TMP = $allowed
New-Item -ItemType Directory -Force -Path $allowed | Out-Null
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
Copy-Item $dll (Join-Path $payload 'service/wintun.dll')
Copy-Item $license (Join-Path $payload 'service/Wintun-LICENSE.txt')
Copy-Item -LiteralPath $identityPath -Destination (Join-Path $payload 'product-identity.json')
$managedRasScript = Join-Path $payload 'service/Provisionner-Pbk-Managed.ps1'
Copy-Item -LiteralPath (Join-Path $root 'windows/client/Kermaria.NativeVpn/Ras/Provisionner-Pbk-Managed.ps1') -Destination $managedRasScript
Copy-Item -LiteralPath $wgDll -Destination (Join-Path $payload 'service/wireguard.dll')
Copy-Item -LiteralPath $wgLicense -Destination (Join-Path $payload 'service/WireGuardNT-LICENSE.txt')
if (-not (Test-Path -LiteralPath (Join-Path $payload 'service/Kermaria.NativeVpn.dll') -PathType Leaf)) { throw 'Moteurs natifs .NET absents du service.' }
$openVpnBuild=$null
if ($OpenVpnCommunityCandidate) { $openVpnBuild=Build-OpenVpnCandidateWorker -Root $root -Output $output -Payload $payload }
if (@(Get-ChildItem -LiteralPath $payload -Recurse -File | Where-Object { $_.Name -match 'NativeLab|LAB_ONLY|ApplyLab|\.(pfx|p12|key|pem)$|(^|[-_])private([-_.]|$)' }).Count -gt 0) { throw 'Artefact de laboratoire ou clé interdite dans le paquet.' }
$auditor=Join-Path $root 'shared/packaging/audit_commercial_payload.py'
& python -B $auditor $payload --report (Join-Path $output 'payload-neutrality-audit.json')
if($LASTEXITCODE -ne 0){throw 'Commercial payload known-value audit failed before signing.'}
$sign = Join-Path $root 'server/control-api/prod-standby-package/Sign-Artifacts.ps1'
$owned = @((Join-Path $payload 'Kermaria.L3Active.Client.exe'), (Join-Path $payload 'Kermaria.L3Active.Client.dll'), (Join-Path $payload 'service/Kermaria.Agent.exe'), (Join-Path $payload 'service/Kermaria.Agent.dll'), (Join-Path $payload 'updater/Kermaria.Update.Service.exe'), (Join-Path $payload 'updater/Kermaria.Update.Service.dll'), (Join-Path $payload 'updater/Kermaria.Update.dll'))
$owned+=@(Get-ChildItem -LiteralPath $payload -Recurse -File | Where-Object { ($_.Name -like 'Kermaria.*.dll' -or $_.Name -like 'Kermaria.*.exe') } | Select-Object -ExpandProperty FullName)
$owned+=@(Get-ChildItem -LiteralPath $payload -Recurse -File -Filter 'Kermaria.Crl.dll'|Select-Object -ExpandProperty FullName)
$owned+=@(Get-ChildItem -LiteralPath $payload -Recurse -File -Filter 'Kermaria.NetworkAccess.dll'|Select-Object -ExpandProperty FullName)
$owned = @($owned | Select-Object -Unique)
foreach($path in $owned){if([version]([Diagnostics.FileVersionInfo]::GetVersionInfo($path).FileVersion) -ne [version]("1.$ProductVersion")){throw 'Version de fichier non conforme à la convention croissante ; paquet refusé.'}}
# Rust PE need not have the managed FileVersion; sign it with the same signer.
if ($OpenVpnCommunityCandidate) { $owned += (Join-Path $payload 'service/kvp-openvpn-client-worker.exe') }
$owned += $managedRasScript

& $sign -CertificatePath $CertificatePath -ArtifactPath $owned|Out-Null
$maintenanceOutput = Join-Path $output 'msi-maintenance'
& dotnet publish (Join-Path $PSScriptRoot 'Maintenance/Maintenance.csproj') -c Release -r win-x64 --self-contained true -p:Version=$ProductVersion @publishArgs -o $maintenanceOutput
if ($LASTEXITCODE -ne 0) { throw 'Publication de la maintenance MSI client échouée.' }
$maintenanceExe = Join-Path $maintenanceOutput 'Kermaria.Client.MsiMaintenance.exe'
& $sign -CertificatePath $CertificatePath -ArtifactPath $maintenanceExe|Out-Null
if ($LabOnly) {
    & python -B $auditor $payload --lab-verified-signatures --report (Join-Path $output 'payload-signed-neutrality-audit.json')
    if ($LASTEXITCODE -ne 0) { throw 'SSL LAB signed payload known-value audit failed.' }
    & python -B $auditor $maintenanceOutput --lab-verified-signatures --report (Join-Path $output 'maintenance-signed-neutrality-audit.json')
    if ($LASTEXITCODE -ne 0) { throw 'SSL LAB maintenance known-value audit failed.' }
}
& python (Join-Path $PSScriptRoot 'payload.py') $payload (Join-Path $output 'Payload.wxs')
if ($LASTEXITCODE -ne 0) { throw 'Inventaire WiX échoué.' }
$packageWxs = Join-Path $PSScriptRoot 'Package.wxs'
$rebootInclude = $null
$msiName = "Kermaria-VPN-Client-$ProductVersion-x64.msi"
if ($OpenVpnCommunityCandidate) { $msiName="Kermaria-VPN-Client-$ProductVersion-x64-LAB-OPENVPN.msi" }
if ($LabOnly) {
    $originalWxs=$packageWxs
    $packageWxs=Join-Path $output 'Package.SSL-LAB.wxs'
    & python -B (Join-Path $root 'lab/ssl-vpn-p0/Test-LabClientMsi.py') --write-wxs $originalWxs $packageWxs
    if ($LASTEXITCODE -ne 0) { throw 'Cannot generate restricted SSL LAB WiX.' }
    & python -B (Join-Path $root 'lab/ssl-vpn-p0/Test-LabClientMsi.py') --check-wxs $packageWxs
    if ($LASTEXITCODE -ne 0) { throw 'SSL LAB WiX condition invalid.' }
    $msiName="Kermaria-VPN-Client-$ProductVersion-win-x64-LAB_ONLY.msi"
}
if ($QualificationRebootLabOnly) {
    $rebootDir = Join-Path $root 'windows/msi/v213-reboot-tests'
    $rebootInclude = Join-Path $rebootDir ("Client{0}.wxi" -f $QualificationRebootAction)
    $packageWxs = Join-Path $output 'Package.Qualification.wxs'
    & (Join-Path $rebootDir 'New-ClientQualificationWxs.ps1') -OriginalPackagePath (Join-Path $PSScriptRoot 'Package.wxs') -OutputPath $packageWxs
    $msiName = "Kermaria-VPN-Client-L3-Active-Qualification-$QualificationRebootAction-LAB_ONLY-$ProductVersion.msi"
}
$msi = Join-Path $output $msiName
$uiExtension=if($OpenVpnCommunityCandidate){'WixToolset.UI.wixext/5.0.2'}else{'WixToolset.UI.wixext'}
$wixArgs = @('build', $packageWxs, (Join-Path $PSScriptRoot 'ActiveWizard.wxs'), (Join-Path $output 'Payload.wxs'), '-ext', $uiExtension, '-loc', (Join-Path $root 'windows/msi/prod-standby/fr-FR.wxl'), '-culture', 'fr-FR', '-arch', 'x64', '-d', "MsiVersion=$ProductVersion", '-d', "PayloadDir=$payload", '-d', "UiAssetDirectory=$(Join-Path $root 'windows/msi/prod-standby/assets')")
$packageName=if($OpenVpnCommunityCandidate){'Kermaria VPN Client OpenVPN LAB ONLY'}else{$identity.displayName}
$wixArgs += @('-d', "PackageName=$packageName")
if ($OpenVpnCommunityCandidate) { $wixArgs += @('-d', 'OpenVpnCommunityCandidate=1') }
$wixArgs += @('-d', "MaintenanceExe=$maintenanceExe")
$wixArgs += @('-ext', 'WixToolset.Util.wixext/5.0.2')
if ($QualificationRebootLabOnly) { $wixArgs += @('-d', "V213RebootInclude=$rebootInclude") }
$wixArgs += @('-o', $msi)
& $WixExe @wixArgs
if ($LASTEXITCODE -ne 0) { throw 'Compilation MSI échouée.' }
if (-not $SkipTests) {
 $tableArgs=@($msi,$ProductVersion); if($OpenVpnCommunityCandidate){$tableArgs+='--openvpn-community-candidate'}
 & python -B (Join-Path $PSScriptRoot 'Test-MsiTables.py') @tableArgs
 if ($LASTEXITCODE -ne 0) { throw 'Contrôle des tables MSI échoué.' }
 if ($LabOnly -and -not $QualificationRebootLabOnly) {
  & python -B (Join-Path $root 'lab/ssl-vpn-p0/Test-LabClientMsi.py') $msi $ProductVersion
  if ($LASTEXITCODE -ne 0) { throw 'Marqueur MSI LAB absent : paquet refusé.' }
 }
}
$cert=if($LabOnly){Get-KermariaCodeSigningCertificate -CertificatePath $CertificatePath}else{Get-Item -LiteralPath $CertificatePath}
if($LabOnly -and $cert.Thumbprint -ine $labCertificate.Thumbprint){throw 'SSL LAB certificate changed during build.'}
if ($LabOnly) {
    $signToolArgs=@(Get-SslLabSignToolArguments -CertificatePath $CertificatePath -Thumbprint $cert.Thumbprint -MsiPath $msi)
    & $SignTool @signToolArgs
    if ($LASTEXITCODE -ne 0) { throw 'SSL LAB signtool signing failed.' }
    & $SignTool verify /pa /all $msi
    if ($LASTEXITCODE -ne 0) { throw 'SSL LAB signtool verification failed.' }
    $sig=Get-AuthenticodeSignature -LiteralPath $msi
} else { $sig=Set-AuthenticodeSignature -LiteralPath $msi -Certificate $cert -HashAlgorithm SHA256 }
$verifiedMsi=Get-AuthenticodeSignature -LiteralPath $msi
if($sig.Status -ne 'Valid' -or $verifiedMsi.Status -ne 'Valid' -or $verifiedMsi.SignerCertificate.Thumbprint -ne $cert.Thumbprint){throw 'Signature MSI invalide.'}
$finalContext=Get-BuildSourceState
if($initialContext.unrelatedWipSha256 -cne $finalContext.unrelatedWipSha256){throw 'Unrelated user WIP changed during release build; preserve and recheck.'}
$sourceFiles = @(Get-SourceInventory)
if ((& git -C $root rev-parse HEAD) -cne $initialCommit -or (($initialSources | ConvertTo-Json -Depth 4 -Compress) -cne ($sourceFiles | ConvertTo-Json -Depth 4 -Compress))) { throw 'Sources modifiées pendant la construction : candidat refusé.' }
$files = @(Get-ChildItem $payload -Recurse -File | Sort-Object FullName | ForEach-Object { [ordered]@{ path=[IO.Path]::GetRelativePath($payload,$_.FullName).Replace('\','/'); sha256=(Get-FileHash $_.FullName -Algorithm SHA256).Hash } })
if ($LabOnly) {
    $export=Join-Path $output 'msi-inspection'
    & $WixExe msi decompile $msi -o (Join-Path $output 'msi-inspection.wxs') -x $export
    if ($LASTEXITCODE -ne 0) { throw 'SSL LAB MSI extraction failed.' }
    $standardTableProof=@(& python -B (Join-Path $PSScriptRoot 'Test-MsiTables.py') $msi $ProductVersion)
    if ($LASTEXITCODE -ne 0) { throw 'SSL LAB post-signature standard MSI tables invalid.' }
    $labTableProof=@(& python -B (Join-Path $root 'lab/ssl-vpn-p0/Test-LabClientMsi.py') $msi $ProductVersion)
    if ($LASTEXITCODE -ne 0) { throw 'SSL LAB post-signature host launch condition invalid.' }
    $exported=@(Get-ChildItem -LiteralPath (Join-Path $export 'File') -Recurse -File)
    $expected=@($files | ForEach-Object { $_['sha256'] } | Group-Object | Sort-Object Name | ForEach-Object { $_.Name+':'+$_.Count })
    $actual=@($exported | ForEach-Object { (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash } |
        Group-Object | Sort-Object Name | ForEach-Object { $_.Name+':'+$_.Count })
    if($exported.Count -ne $files.Count -or (Compare-Object $expected $actual)){throw 'SSL LAB MSI payload differs from signed manifest.'}
    if((Get-FileHash -LiteralPath (Join-Path $export 'Binary/ClientMsiMaintenance')).Hash -cne (Get-FileHash -LiteralPath $maintenanceExe).Hash){throw 'SSL LAB MSI maintenance binary differs.'}
    [ordered]@{schema='kermaria-ssl-lab-msi-inspection-v1'; payloadCount=$files.Count; extractedCount=$exported.Count;
        payloadHashMultiset='MATCH'; maintenanceBinary='MATCH'; msiSha256=(Get-FileHash -LiteralPath $msi -Algorithm SHA256).Hash;
        tablesPhase='after_signature_and_extraction'; standardTables=$standardTableProof; labHostCondition=$labTableProof;
        note='Extraction and hash comparison, not native installation or commercial signature neutrality.'} |
        ConvertTo-Json | Set-Content -LiteralPath (Join-Path $output 'msi-inspection.json') -Encoding utf8
    $finalContext=Get-BuildSourceState
    if($initialContext.unrelatedWipSha256 -cne $finalContext.unrelatedWipSha256 -or
       (($initialSources | ConvertTo-Json -Depth 4 -Compress) -cne ((@(Get-SourceInventory)) | ConvertTo-Json -Depth 4 -Compress))) {
        throw 'Sources or unrelated work changed during SSL LAB inspection.'
    }
}
$qualification = if ($QualificationRebootLabOnly) { [ordered]@{ scope='LAB_ONLY'; scenario=$QualificationRebootAction; include_sha256=(Get-FileHash -LiteralPath $rebootInclude -Algorithm SHA256).Hash; generated_package_sha256=(Get-FileHash -LiteralPath $packageWxs -Algorithm SHA256).Hash } } else { $null }
$buildScope=if($OpenVpnCommunityCandidate){'LAB_OPENVPN_ONLY_NOT_PUBLISHED'}elseif($LabOnly){'LAB_ONLY_NOT_PUBLISHED'}else{'PROD_CANDIDATE'}
$buildManifest=[ordered]@{ schema=1; productName=$packageName; installRoot=$identity.editions.client.installRoot; newDataRoot=$identity.editions.client.newDataRoot; existingDataRoots=$identity.existingDataRoots; scope=$buildScope; CandidateShippingState='NO_GO'; testsPerformed=(-not $SkipTests); qualificationStatus='NO_GO'; lab_only=([bool]$LabOnly -or [bool]$OpenVpnCommunityCandidate); legacy071ProductCode='{54EB92B8-570E-4DC5-B6F8-5502CD44014B}'; guard='RUNTIME_AUTHORIZATION_SEPARATE'; updater='DISABLED_UNQUALIFIED'; installationAuthorization='LOCAL_ADMIN_ONLY'; installationMode='EMPTY'; defaultNetworkObjectsCreated=$false; servicesStartedAutomatically=$true; product_source_clean=$true; build_branch=$finalContext.branch; unrelated_wip_preserved=$true; unrelated_wip_sha256=$finalContext.unrelatedWipSha256; product_version=$ProductVersion; qualification_reboot=$qualification; source_commit=(& git -C $root rev-parse HEAD); source_worktree_dirty=$finalContext.worktreeDirty; tracked_source_dirty=($trackedChanges.Count -gt 0); source_files=$sourceFiles; msi=[IO.Path]::GetFileName($msi); msi_sha256=(Get-FileHash $msi -Algorithm SHA256).Hash; signer=$cert.Thumbprint; files=$files }
if($LabOnly){$buildManifest['commercial_signature_neutral']=$false; $buildManifest['product_source_paths']=$sourcePaths}
if($OpenVpnCommunityCandidate){$buildManifest['mode']='OPENVPN_COMMUNITY_CANDIDATE'; $buildManifest['openvpn_community_candidate']=$true; $buildManifest['openvpn_worker']=$openVpnBuild; $buildManifest['distribution']='NOT_PUBLISHED'; $buildManifest['product_source_paths']=$sourcePaths}
$buildManifest | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $output 'manifest.json') -Encoding utf8
if($OpenVpnCommunityCandidate){
 Invoke-OpenVpnMsiExtraction -WixExe $WixExe -Msi $msi -Output $output -ProductVersion $ProductVersion -SourceCommit $SourceCommit -Root $root
 $inspectionContext=Get-BuildSourceState
 if($initialContext.unrelatedWipSha256 -cne $inspectionContext.unrelatedWipSha256 -or (($initialSources | ConvertTo-Json -Depth 4 -Compress) -cne ((@(Get-SourceInventory)) | ConvertTo-Json -Depth 4 -Compress))){throw 'Sources or unrelated work changed during OpenVPN LAB inspection.'}
}
if ($LabOnly -and -not $QualificationRebootLabOnly) {
 Copy-Item -LiteralPath (Join-Path $output 'manifest.json') -Destination (Join-Path $output 'build-manifest.json')
 [ordered]@{ schema='kermaria-lab-edition-v1'; scope='LAB_ONLY_NOT_PUBLISHED'; edition='client'; version=$ProductVersion; targetOS='windows-11-x64'; sourceCommit=$initialCommit; sourceBranch=$finalContext.branch; sourceDirty=$false; transportPrimary='tls_tcp'; tlsMinimum='1.3'; protocolAdmission='KVP3'; package=$msiName; packageSha256=(Get-FileHash $msi -Algorithm SHA256).Hash; buildManifest='build-manifest.json'; buildManifestSha256=(Get-FileHash (Join-Path $output 'build-manifest.json') -Algorithm SHA256).Hash; signerThumbprint=$cert.Thumbprint; customNdisDriverIncluded=$false; profile='NotDistributed'; prerequisites=@('Windows 11 x64', 'approved client profile and signed policy provisioned separately', 'TLS 1.3 endpoint and trusted certificates', 'native lifecycle and VPN qualification required'); nativeVpnQualified=$false; nativeMsiLifecycleQualified=$false; publicationPerformed=$false } | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $output 'edition-manifest.json') -Encoding utf8
}

if ($LabOnly -and -not $QualificationRebootLabOnly) { & (Join-Path $root 'shared/packaging/Test-LabEdition.ps1') -Directory $output -ExpectedEdition client -ExpectedVersion $ProductVersion -ExpectedCommit $initialCommit }
