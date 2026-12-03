#requires -Version 7.2
param([Parameter(Mandatory)][string]$Bundle,[Parameter(Mandatory)][string]$ExpectedBundleSha256,
 [Parameter(Mandatory)][string]$ExpectedPayloadCommit,[Parameter(Mandatory)][string]$CertificatePath,
 [Parameter(Mandatory)][string]$WireGuardSdkDirectory,
 [Parameter(Mandatory)][string]$SiteIpsecRuntimeDirectory,
 [Parameter(Mandatory)][hashtable]$SiteIpsecRuntimeSha256,
 [Parameter(Mandatory)][string]$WorkDirectory,[Parameter(Mandatory)][string]$WixExe,[string]$CargoCacheDirectory,
 [ValidatePattern('^[a-fA-F0-9]{64}$')][string]$ExpectedBundleSignerCertificateSha256,
 [string[]]$ForbiddenReleaseMarker=@(),[string]$TimestampServer,
 [ValidatePattern('^[0-9]+\.[0-9]+\.[0-9]+$')][string]$ProductVersion='1.0.11',[switch]$Publish,
 [switch]$LabIpsec,[ValidatePattern('^[a-z0-9][a-z0-9-]{5,39}$')][string]$LabBuildId)
$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '../../..')).Path
$branch=(& git -C $root branch --show-current).Trim()
if($LabIpsec){
 if($branch -cne 'feature/site-to-site' -or $Publish -or $ProductVersion -cnotin @('1.0.56','1.0.57','1.0.58','1.0.59','1.0.60','1.0.61') -or -not $LabBuildId){throw 'IPsec LAB requires its dedicated branch, reserved version, build ID and no official publication'}
}elseif($branch -cne 'main' -or $LabBuildId){throw 'Main required'}
$sourcePaths=@('crates','shared/WindowsBootIdentity.cs','shared/Kermaria.Configuration','shared/Kermaria.NetworkAccess','shared/packaging',
 'shared/production-migration/Guard','server/pki/Kermaria.Crl','server/ssl-tls-service-host/Protection.cs','server/ssl-tls-service-host/Job.cs',
 'server/control-api/Kermaria.CommercialHost','server/control-api/Kermaria.ControlApi','server/control-api/prod-standby-package',
 'server/production-edition','server/tcp-ingress/TcpIngress','server/web/src','server/web/package.json','server/web/package-lock.json',
 'server/web/index.html','server/web/tsconfig.json','server/web/vite.config.ts','server/web/public',
 'windows/server/Kermaria.NativeGateway.Host','windows/server/Kermaria.NativeGateway.Policy',
 'windows/server/Kermaria.NativeGateway.Transport','windows/server/Kermaria.NativeGateway.WireGuard',
 'windows/server/Kermaria.Rras','windows/client/Kermaria.NativeVpn','Directory.Build.props','Cargo.toml','Cargo.lock')
if(@(& git -C $root status --porcelain -- $sourcePaths).Count){throw 'Commit the release sources before building; unrelated WIP is preserved'}
$sourceCommit=(& git -C $root rev-parse HEAD).Trim()
if((Get-FileHash -LiteralPath $Bundle).Hash -ine $ExpectedBundleSha256){throw 'Pinned server ZIP mismatch'}
$markers=@($ForbiddenReleaseMarker|Where-Object {-not [string]::IsNullOrWhiteSpace($_)})
if($Publish -and $markers.Count -eq 0){throw 'Supply the environment markers to audit before publishing a commercial MSI'}
if($markers.Count -gt 0){
 $buildLocations=@($root,$root.Replace('\','/'))
 if($env:USERPROFILE){$buildLocations+=@($env:USERPROFILE,$env:USERPROFILE.Replace('\','/'))}
 $markers=@($markers + $buildLocations | Select-Object -Unique)
}
$signingTools=Join-Path $root 'server/control-api/prod-standby-package'
. (Join-Path $signingTools 'CodeSigningCertificate.ps1')
$cert=Get-KermariaCodeSigningCertificate -CertificatePath $CertificatePath -ForbiddenReleaseMarker $markers
$publisher=$cert.GetCertHashString('SHA256')
$basePublisher=if($ExpectedBundleSignerCertificateSha256){$ExpectedBundleSignerCertificateSha256}else{$publisher}
& (Join-Path $PSScriptRoot '../Verify-ProductionBundle.ps1') -Bundle $Bundle -ExpectedCommit $ExpectedPayloadCommit -ExpectedSignerCertificateSha256 $basePublisher|Out-Null
function Test-ReleaseNeutrality([string]$Path){
 if($markers.Count -eq 0){return}
 $scanArgs=@(foreach($marker in $markers){"--marker=$marker"})
 & python -B (Join-Path $PSScriptRoot 'verify_neutrality.py') $Path @scanArgs
 if($LASTEXITCODE){throw 'MSI commercial neutrality audit failed'}
}
$siteIpsecNames=@('Kermaria.SiteIpsec.exe','swanctl.exe','libcrypto-4-x64.dll','COPYING-strongSwan','LICENSE-OpenSSL')
if($SiteIpsecRuntimeSha256.Count -ne $siteIpsecNames.Count){throw 'Site IPsec SHA-256 pins must contain exactly the five required filenames'}
foreach($key in $SiteIpsecRuntimeSha256.Keys){
 if($key -isnot [string] -or $siteIpsecNames -cnotcontains $key -or
    $SiteIpsecRuntimeSha256[$key] -isnot [string] -or $SiteIpsecRuntimeSha256[$key] -notmatch '^[a-fA-F0-9]{64}$'){
  throw 'Invalid Site IPsec filename or SHA-256 pin'
 }
}
if(-not [IO.Path]::IsPathFullyQualified($SiteIpsecRuntimeDirectory) -or $SiteIpsecRuntimeDirectory.StartsWith('\\')){
 throw 'Site IPsec input must be an absolute local directory'
}
$siteIpsecRoot=[IO.Path]::GetFullPath($SiteIpsecRuntimeDirectory)
$siteItem=Get-Item -LiteralPath $siteIpsecRoot -Force
if(-not $siteItem.PSIsContainer){throw 'Site IPsec input directory is required'}
for($current=$siteItem;$null -ne $current;$current=$current.Parent){
 if(($current.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'Site IPsec input path contains a reparse point'}
}
foreach($name in $siteIpsecNames){
 $item=Get-Item -LiteralPath (Join-Path $siteIpsecRoot $name) -Force
 if($item.PSIsContainer -or $item.Name -cne $name -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){
  throw "Invalid Site IPsec input file: $name"
 }
}
$wireGuardSdk=(Resolve-Path -LiteralPath $WireGuardSdkDirectory).Path
$wireGuardDll=Join-Path $wireGuardSdk 'bin/amd64/wireguard.dll'
$wireGuardLicense=Join-Path $wireGuardSdk 'LICENSE.txt'
$wireGuardHash=(Get-FileHash -LiteralPath $wireGuardDll).Hash
if($wireGuardHash -cne 'B1B85E072C45D81358BE29D94C599DC76652F912BE8C0F0A41E2D5D89A6461D3' -or
 (Get-FileHash -LiteralPath $wireGuardLicense).Hash -cne '899D95154986F755D02FEA5DA6781C6054C83F8B1D32BF28EADEB9FBCE0E9003'){
 throw 'WireGuardNT SDK 1.1 binary or license hash mismatch'
}
$wireGuardSignature=Get-AuthenticodeSignature -LiteralPath $wireGuardDll
if($wireGuardSignature.Status -ne 'Valid' -or $wireGuardSignature.SignerCertificate.Thumbprint -cne '1B3AFA5E2A76BB51F00020002DCCADB165689C33'){
 throw 'WireGuardNT vendor signature mismatch'
}
$work=[IO.Path]::GetFullPath($WorkDirectory)
if(-not $work.StartsWith((Join-Path $root '.codex')+'\',[StringComparison]::OrdinalIgnoreCase) -or (Test-Path $work)){throw 'Fresh project-local build directory required'}
New-Item -ItemType Directory $work|Out-Null
. (Join-Path $root 'shared/packaging/NeutralBuildEnvironment.ps1')
Set-KermariaNeutralBuildEnvironment -RepositoryRoot $root
$env:DOTNET_CLI_HOME=Join-Path $work 'dotnet-home';$env:TEMP=Join-Path $work 'tmp';$env:TMP=$env:TEMP
New-Item -ItemType Directory -Force $env:TEMP,$env:DOTNET_CLI_HOME|Out-Null
$payload=Join-Path $work 'payload';New-Item -ItemType Directory $payload|Out-Null
# The immutable ZIP supplies unchanged CRL/guard assets. Rebuild engine, API, Web and
# setup, admin and the service host from main; do not ship its old manifest over modified payload files.
Add-Type -AssemblyName System.IO.Compression.FileSystem
$archive=[IO.Compression.ZipFile]::OpenRead($Bundle)
try{foreach($entry in $archive.Entries){
 if($entry.FullName.EndsWith('/') -or $entry.FullName -in @('manifest.json','manifest.p7s') -or $entry.FullName.StartsWith('install/') -or $entry.FullName.StartsWith('api/wwwroot/') -or $entry.FullName.StartsWith('admin/',[StringComparison]::OrdinalIgnoreCase) -or $entry.FullName.StartsWith('native-gateway/',[StringComparison]::OrdinalIgnoreCase) -or $entry.FullName.StartsWith('site-to-site/',[StringComparison]::OrdinalIgnoreCase)){continue}
 $target=[IO.Path]::GetFullPath((Join-Path $payload $entry.FullName))
 if(-not $target.StartsWith($payload+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'Archive path escapes payload'}
 New-Item -ItemType Directory -Force ([IO.Path]::GetDirectoryName($target))|Out-Null
 $from=$entry.Open();try{$to=[IO.File]::Open($target,'CreateNew','Write','None');try{$from.CopyTo($to)}finally{$to.Dispose()}}finally{$from.Dispose()}
}}finally{$archive.Dispose()}
$siteIpsecPayload=Join-Path $payload 'site-to-site'
New-Item -ItemType Directory $siteIpsecPayload|Out-Null
foreach($name in $siteIpsecNames){
 $source=Join-Path $siteIpsecRoot $name
 $destination=Join-Path $siteIpsecPayload $name
 $inputFile=[IO.File]::Open($source,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
 try{
  $inputHash=(Get-FileHash -InputStream $inputFile -Algorithm SHA256).Hash
  if($inputHash -ine $SiteIpsecRuntimeSha256[$name]){throw "Site IPsec input hash mismatch: $name"}
  $inputFile.Position=0
  $outputFile=[IO.File]::Open($destination,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
  try{$inputFile.CopyTo($outputFile)}finally{$outputFile.Dispose()}
 }finally{$inputFile.Dispose()}
 if((Get-FileHash -LiteralPath $destination -Algorithm SHA256).Hash -ine $SiteIpsecRuntimeSha256[$name]){
  throw "Site IPsec staged hash mismatch: $name"
 }
}
$env:CARGO_TARGET_DIR=Join-Path $root '.codex/builds/cargo-commercial-server'
if($CargoCacheDirectory){
 $cache=[IO.Path]::GetFullPath($CargoCacheDirectory)
 if(-not $cache.StartsWith((Join-Path $root '.codex')+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'Project-local Cargo cache required'}
 $env:CARGO_TARGET_DIR=$cache
}
Push-Location $root
try{
 & "$env:USERPROFILE/.cargo/bin/cargo.exe" build -p kvp-server --bin kvp-server-production --bin kvp-commercial-authority --release --locked --offline
 if($LASTEXITCODE){throw 'Server engine compilation failed'}
 & "$env:USERPROFILE/.cargo/bin/cargo.exe" build -p kvp-ipsec --bin kvp-ipsec --release --locked --offline
 if($LASTEXITCODE){throw 'Native IPsec lease helper compilation failed'}
}finally{Pop-Location}
$engine=Join-Path $payload 'engine/kvp-server-production.exe'
Copy-Item -LiteralPath (Join-Path $env:CARGO_TARGET_DIR 'release/kvp-server-production.exe') -Destination $engine -Force
$authority=Join-Path $payload 'engine/kvp-commercial-authority.exe'
Copy-Item -LiteralPath (Join-Path $env:CARGO_TARGET_DIR 'release/kvp-commercial-authority.exe') -Destination $authority -Force
& (Join-Path $signingTools 'Sign-Artifacts.ps1') -CertificatePath $CertificatePath -ArtifactPath @($engine,$authority) -TimestampServer $TimestampServer|Out-Null
$projects=@(
 @('server/control-api/Kermaria.CommercialHost/CommercialHost.csproj','api'),
 @('server/production-edition/Setup/Setup.csproj','setup'),
 @('server/production-edition/Admin/Admin.csproj','admin'),
 @('server/production-edition/Host/ProductionHost.csproj','host'),
 @('windows/server/Kermaria.NativeGateway.Host/Kermaria.NativeGateway.Host.csproj','native-gateway'),
 @('windows/server/Kermaria.NativeGateway.Transport/Probe/Transport.NativeProbe.csproj','native-gateway/probe')
)
foreach($item in $projects){
 $artifacts=Join-Path $work ('build-'+$item[1].Replace('/','-'))
 & dotnet publish (Join-Path $root $item[0]) -c Release -r win-x64 --self-contained true --artifacts-path $artifacts -o (Join-Path $payload $item[1]) "-p:Version=$ProductVersion" -p:UseSharedCompilation=false
 if($LASTEXITCODE){throw "Server publication failed for $($item[1])"}
}
$adminExe=Join-Path $payload 'admin/Kermaria.Server.Admin.exe'
if(-not (Test-Path -LiteralPath $adminExe -PathType Leaf)){throw 'Missing server admin executable'}
$nativeGateway=Join-Path $payload 'native-gateway'
Copy-Item -LiteralPath (Join-Path $env:CARGO_TARGET_DIR 'release/kvp-ipsec.exe') -Destination $nativeGateway
foreach($moduleFile in @('Kermaria.NativeGateway.Host.exe','Kermaria.NativeGateway.Policy.dll',
 'Kermaria.NativeGateway.Transport.dll','Kermaria.NativeGateway.WireGuard.dll','probe/Transport.NativeProbe.exe')){
 if(-not (Test-Path -LiteralPath (Join-Path $nativeGateway $moduleFile) -PathType Leaf)){
  throw "Missing native gateway component: $moduleFile"
 }
}
Copy-Item -LiteralPath $wireGuardDll -Destination (Join-Path $nativeGateway 'wireguard.dll')
Copy-Item -LiteralPath $wireGuardLicense -Destination (Join-Path $nativeGateway 'WireGuardNT-LICENSE.txt')
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'NATIVE-GATEWAY.md') -Destination $nativeGateway
if((Get-FileHash -LiteralPath (Join-Path $nativeGateway 'wireguard.dll')).Hash -cne $wireGuardHash){
 throw 'Packaged WireGuardNT hash mismatch'
}
$web=Join-Path $work 'wwwroot'
Push-Location (Join-Path $root 'server/web')
try{
 & node './node_modules/typescript/bin/tsc' --noEmit
 if($LASTEXITCODE){throw 'Server Web TypeScript verification failed'}
 & node './node_modules/vite/bin/vite.js' build --outDir $web
 if($LASTEXITCODE){throw 'Server Web publication failed'}
}finally{Pop-Location}
Copy-Item -LiteralPath $web -Destination (Join-Path $payload 'api/wwwroot') -Recurse
$owned=@(Get-ChildItem (Join-Path $payload 'api'),(Join-Path $payload 'setup'),(Join-Path $payload 'admin'),(Join-Path $payload 'host'),$nativeGateway -Recurse -File |
 Where-Object {$_.Name -match '^Kermaria\..*\.(dll|exe)$' -or $_.Name -in @('Transport.NativeProbe.exe','Transport.NativeProbe.dll','kvp-ipsec.exe')})
$siteIpsecBinaries=@('Kermaria.SiteIpsec.exe','swanctl.exe','libcrypto-4-x64.dll' | ForEach-Object {Join-Path $siteIpsecPayload $_})
$resign=@()
if($basePublisher -ine $publisher){
 # The validated ZIP contributes CRL and guard assets that survive the rebuild.
 # Transfer only artifacts still signed by the pinned bundle publisher.
 foreach($folder in @('crl','guard','host')){
  foreach($file in Get-ChildItem -LiteralPath (Join-Path $payload $folder) -Recurse -File){
   if($file.Extension -notin @('.exe','.dll','.ps1') -or $file.FullName -in $owned.FullName){continue}
   $old=Get-AuthenticodeSignature -LiteralPath $file.FullName
   if($null -ne $old.SignerCertificate -and $old.SignerCertificate.GetCertHashString('SHA256') -ieq $basePublisher){
    if($old.Status -ne 'Valid'){throw 'Invalid inherited signature in the verified bundle'}
    $resign+=$file.FullName
   }
  }
 }
}
& (Join-Path $signingTools 'Sign-Artifacts.ps1') -CertificatePath $CertificatePath -ArtifactPath @($owned.FullName + $resign + $siteIpsecBinaries) -TimestampServer $TimestampServer|Out-Null
& git -C $root diff --quiet $sourceCommit -- $sourcePaths
if($LASTEXITCODE -ne 0 -or @(& git -C $root status --porcelain -- $sourcePaths).Count){
 throw 'Server release sources changed during the build'
}
# Bind the actual rebuilt payload, including the engine, to a fresh signed
# runtime manifest. The v1 host protocol version is independent of MSI version.
$files=@(Get-ChildItem $payload -Recurse -File|Sort-Object FullName|ForEach-Object{
 [ordered]@{path=[IO.Path]::GetRelativePath($payload,$_.FullName).Replace('\','/');bytes=$_.Length;sha256=(Get-FileHash $_.FullName).Hash.ToLowerInvariant()}
})
$nativeGatewayManifest=[ordered]@{
 directory='native-gateway'
 protocols=@('ikev2','l2tp_ipsec','wireguard')
 activation='MANUAL'
 requiresManagedNativeBroker=$true
 wireGuardNtSha256=$wireGuardHash
}
$siteIpsecManifest=[ordered]@{directory='site-to-site';activation='MANUAL';inputSha256=[ordered]@{}}
foreach($name in $siteIpsecNames){$siteIpsecManifest.inputSha256[$name]=$SiteIpsecRuntimeSha256[$name].ToLowerInvariant()}
$manifest=[ordered]@{schema='kermaria-server-production-candidate-v1';scope='PRODUCTION_TARGET_CANDIDATE';version='1.0.0';productVersion=$ProductVersion;sourceCommit=$sourceCommit;baseCrlAndGuardPayloadCommit=$ExpectedPayloadCommit;rebuiltHost=$true;configurationState='EMPTY';dataAdmissionDefault='DENY';defaultNetworkObjectsCreated=$false;nativeGateway=$nativeGatewayManifest;siteToSiteRuntime=$siteIpsecManifest;nativeRuntimeReady=$false;deployment='NO_GO';files=$files}
$manifestPath=Join-Path $payload 'manifest.json'
[IO.File]::WriteAllText($manifestPath,($manifest|ConvertTo-Json -Depth 8),[Text.UTF8Encoding]::new($false))
Add-Type -AssemblyName System.Security.Cryptography.Pkcs
$cms=[Security.Cryptography.Pkcs.SignedCms]::new([Security.Cryptography.Pkcs.ContentInfo]::new([IO.File]::ReadAllBytes($manifestPath)),$true)
$signer=[Security.Cryptography.Pkcs.CmsSigner]::new($cert);$signer.DigestAlgorithm=[Security.Cryptography.Oid]::new('2.16.840.1.101.3.4.2.1')
$private=[Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($cert)
if($null -eq $private){throw 'Expected existing RSA signing provider unavailable'}
try{
 $signer.PrivateKey=$private;$signer.SignaturePadding=[Security.Cryptography.RSASignaturePadding]::Pkcs1
 $cms.ComputeSignature($signer);$cms.CheckSignature($false)
}finally{$private.Dispose()}
$manifestSignature=Join-Path $payload 'manifest.p7s'
[IO.File]::WriteAllBytes($manifestSignature,$cms.Encode())
$manifestHash=(Get-FileHash -LiteralPath $manifestPath -Algorithm SHA256).Hash
$manifestSignatureHash=(Get-FileHash -LiteralPath $manifestSignature -Algorithm SHA256).Hash
$managementHash=(Get-FileHash -LiteralPath (Join-Path $payload 'api/Kermaria.ControlApi.exe') -Algorithm SHA256).Hash
$maintenance=Join-Path $work 'msi-maintenance'
& dotnet publish (Join-Path $PSScriptRoot 'Maintenance/Maintenance.csproj') -c Release -r win-x64 --self-contained true --artifacts-path (Join-Path $work 'build-msi-maintenance') -o $maintenance "-p:Version=$ProductVersion" -p:UseSharedCompilation=false
if($LASTEXITCODE){throw 'Server MSI maintenance tool compilation failed'}
$maintenanceExe=Join-Path $maintenance 'Kermaria.Server.MsiMaintenance.exe'
& (Join-Path $signingTools 'Sign-Artifacts.ps1') -CertificatePath $CertificatePath -ArtifactPath $maintenanceExe -TimestampServer $TimestampServer|Out-Null
Test-ReleaseNeutrality $maintenanceExe
Test-ReleaseNeutrality $payload
& python -B (Join-Path $PSScriptRoot 'payload.py') $payload (Join-Path $work 'Payload.wxs')
if($LASTEXITCODE){throw 'Server MSI file authoring failed'}
$out=Join-Path $work $(if($LabIpsec){"Kermaria-VPN-Server-$ProductVersion-LAB-IPSEC-$LabBuildId-x64.msi"}else{"Kermaria-VPN-Server-$ProductVersion-x64.msi"})
$wixArgs=@('build',(Join-Path $PSScriptRoot 'Package.wxs'),(Join-Path $work 'Payload.wxs'),'-arch','x64','-ext','WixToolset.UI.wixext','-ext','WixToolset.Util.wixext','-culture','fr-FR','-d',"PayloadDir=$payload",'-d',"MsiVersion=$ProductVersion",'-d',"MaintenanceExe=$maintenanceExe",'-d',"ManifestSha256=$manifestHash",'-d',"ManifestSignatureSha256=$manifestSignatureHash",'-d',"ManagementSha256=$managementHash")
if($LabIpsec){$wixArgs+=@('-d','KermariaLabTarget=IPSEC')}
$wixArgs+=@('-o',$out)
& $WixExe @wixArgs
if($LASTEXITCODE){throw 'Server MSI compilation failed'}
$signatureArgs=@{LiteralPath=$out;Certificate=$cert;HashAlgorithm='SHA256'}
if($TimestampServer){$signatureArgs.TimestampServer=$TimestampServer}
$signature=Set-AuthenticodeSignature @signatureArgs
if($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Thumbprint -ne $cert.Thumbprint -or
   ($TimestampServer -and $null -eq $signature.TimeStamperCertificate)){throw 'Server MSI signing or requested timestamp failed'}
Test-ReleaseNeutrality $out
$provenance=[ordered]@{
 file=[IO.Path]::GetFileName($out);sha256=(Get-FileHash $out).Hash
 baseCrlAndGuardPayloadCommit=$ExpectedPayloadCommit;rebuiltHost=$true;engineApiWebSetupAndHostCommit=$manifest.sourceCommit
 engineSha256=(Get-FileHash $engine).Hash;manifestSha256=(Get-FileHash $manifestPath).Hash;manifestDetachedCms=$true
 bundleSha256=$ExpectedBundleSha256;installationMode='EMPTY_WITH_LOCAL_ADMIN_WIZARD'
 receiptRequired=$false;domainRequired=$false;serviceStarts='AfterExplicitWizardConfiguration'
 managementStartup='AutomaticAtWindowsBoot';engineStartupAtWindowsBoot='DisabledUntilAuthorized'
 passwordOnCommandLine=$false;nativeGateway=$nativeGatewayManifest;siteToSiteRuntime=$siteIpsecManifest;nativeTestsPerformed=$false
}
if($LabIpsec){$provenance.deliveryScope='LAB_IPSEC_ONLY';$provenance.labBuildId=$LabBuildId;$provenance.sourceBranch=$branch}
$provenance|ConvertTo-Json -Depth 5|Set-Content (Join-Path $work 'provenance.json')
if($LabIpsec){
 $release=Join-Path $root "Releases/LAB-IPsec/$LabBuildId"
 if(Test-Path -LiteralPath $release){throw 'LAB destination already exists; preserve prior candidates'}
 New-Item -ItemType Directory -Path $release -Force|Out-Null
 $destination=Join-Path $release ([IO.Path]::GetFileName($out))
 Copy-Item -LiteralPath $out -Destination $destination
 if((Get-FileHash $destination).Hash -cne (Get-FileHash $out).Hash -or (Get-AuthenticodeSignature $destination).Status -ne 'Valid'){throw 'LAB MSI integrity verification failed'}
 ((Get-FileHash $destination).Hash+'  '+[IO.Path]::GetFileName($destination))|Set-Content -LiteralPath ($destination+'.sha256')
 Copy-Item -LiteralPath (Join-Path $work 'provenance.json') -Destination ($destination+'.provenance.json')
 $destination
}
if($Publish){
 $release=Join-Path $root "Releases/Serveur/$ProductVersion";New-Item -ItemType Directory -Force $release|Out-Null
 $destination=Join-Path $release ([IO.Path]::GetFileName($out))
 foreach($file in @($destination,($destination+'.sha256'),($destination+'.provenance.json'))){if(Test-Path -LiteralPath $file){throw 'Release destination already exists; historical releases are preserved'}}
 Copy-Item -LiteralPath $out -Destination $destination
 if((Get-FileHash $destination).Hash -cne (Get-FileHash $out).Hash -or (Get-AuthenticodeSignature $destination).Status -ne 'Valid'){throw 'Published MSI integrity verification failed'}
 ((Get-FileHash $destination).Hash+'  '+[IO.Path]::GetFileName($destination))|Set-Content -LiteralPath ($destination+'.sha256')
 Copy-Item -LiteralPath (Join-Path $work 'provenance.json') -Destination ($destination+'.provenance.json')
 $destination
}
$out
