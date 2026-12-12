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
 [switch]$OpenVpnCommunityCandidate,
 [switch]$LabSsl,[switch]$LabIpsec,[ValidatePattern('^[0-9a-f]{40}$')][string]$SourceCommit,
 [ValidatePattern('^[a-z0-9][a-z0-9-]{5,43}$')][string]$LabBuildId,[string]$SignTool,
 [string]$LabWixUiExtension,[string]$LabWixUtilExtension)
$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '../../..')).Path
$branch=((& git -C $root branch --show-current) -join '').Trim()
if($LabSsl -and $LabIpsec){throw 'Choose exactly one LAB purpose.'}
if($OpenVpnCommunityCandidate -and ($Publish -or $LabSsl -or $LabIpsec -or $CargoCacheDirectory)){
 throw 'Choose the standalone OpenVPN Community candidate with an isolated Cargo directory and no publication.'
}
if($LabSsl){
 . (Join-Path $root 'lab/ssl-vpn-p0/LabServerGate.ps1')
 Assert-LabServerMode $branch $true ([bool]$Publish) $ProductVersion $SourceCommit ((& git -C $root rev-parse HEAD).Trim()) $LabBuildId
 if($ExpectedPayloadCommit -cnotmatch '^[0-9a-f]{40}$' -or $ExpectedBundleSha256 -notmatch '^[0-9A-Fa-f]{64}$' -or
    $ExpectedBundleSignerCertificateSha256 -notmatch '^[0-9A-Fa-f]{64}$' -or
    -not [IO.Path]::IsPathFullyQualified($Bundle) -or -not [IO.Path]::IsPathFullyQualified($WixExe) -or
    -not [IO.Path]::IsPathFullyQualified($WireGuardSdkDirectory)){throw 'SSL LAB requires explicit pinned local inputs.'}
 Assert-LabServerBundlePins $ExpectedBundleSha256 $ExpectedPayloadCommit $ExpectedBundleSignerCertificateSha256
 foreach($required in @('9f800e5191ce8e3760ce9dc3014dbe05512b04f4','2fef70b1c754443d6af341175db435af96a5f613',
                        '4a22140fe002ea60bead4eb5c0644205bd6c38e7','17a5b2478a690e58f4028ad341a636a0c351a5dd')){
  & git -C $root merge-base --is-ancestor $required $SourceCommit
  if($LASTEXITCODE -ne 0){throw 'SSL LAB required source commit missing.'}
 }
 Assert-LabServerInputPath $Bundle $false
 Assert-LabServerInputPath $WixExe $false
 Assert-LabServerInputPath $WireGuardSdkDirectory $true
 if((Get-FileHash -LiteralPath $WixExe -Algorithm SHA256).Hash -cne '69F845C25BD485C9DB93B9D6020F4B69CC63DBB2DCAE64091EFF4AC54F67F22A'){throw 'SSL LAB WiX digest mismatch.'}
 foreach($extension in @(@($LabWixUiExtension,'5CE7F958B6A2B57BCB98C19615C5A3DA46976A6E78A6AF055FDEF99E9E9E8F06'),@($LabWixUtilExtension,'C76CD00E8800CF785FF3CFFD2ED3475915B487C7A3D441A266175CDC326912EB'))){
  Assert-LabServerWixExtension $extension[0] $extension[1]
 }
}elseif($LabIpsec){
 if($branch -cne 'feature/site-to-site' -or $Publish -or
    $ProductVersion -cnotin @('1.0.56','1.0.57','1.0.58','1.0.59','1.0.60','1.0.61') -or
    $LabBuildId -cnotmatch '^[a-z0-9][a-z0-9-]{5,39}$' -or
    $SourceCommit -or $SignTool -or $LabWixUiExtension -or $LabWixUtilExtension){
  throw 'IPsec LAB requires its dedicated branch, reserved version, build ID and no SSL or official publication options'
 }
}elseif($branch -cne 'main' -or ($SourceCommit -and -not $OpenVpnCommunityCandidate) -or $LabBuildId -or $SignTool -or $LabWixUiExtension -or $LabWixUtilExtension){
 throw 'Main required'
}
$sourcePaths=@('crates','shared/WindowsBootIdentity.cs','shared/Kermaria.Configuration','shared/Kermaria.NetworkAccess','shared/packaging',
 'shared/production-migration/Guard','server/pki/Kermaria.Crl','server/ssl-tls-service-host/Protection.cs','server/ssl-tls-service-host/Job.cs',
 'server/control-api/Kermaria.CommercialHost','server/control-api/Kermaria.ControlApi','server/control-api/prod-standby-package',
 'server/production-edition','server/tcp-ingress/TcpIngress','server/web/src','server/web/package.json','server/web/package-lock.json',
 'server/web/index.html','server/web/tsconfig.json','server/web/vite.config.ts','server/web/public',
 'windows/server/Kermaria.NativeGateway.Host','windows/server/Kermaria.NativeGateway.Policy',
 'windows/server/Kermaria.NativeGateway.Transport','windows/server/Kermaria.NativeGateway.WireGuard',
 'windows/server/Kermaria.Rras','windows/client/Kermaria.NativeVpn','Directory.Build.props','Cargo.toml','Cargo.lock')
if($LabSsl){
 $webPublicPath=Join-Path $root 'server/web/public'
 $initialWebPublicPresent=Test-Path -LiteralPath $webPublicPath
 if(-not $initialWebPublicPresent){$sourcePaths=@($sourcePaths|Where-Object {$_ -cne 'server/web/public'})}
 $sourcePaths+=@('lab/ssl-vpn-p0/LabServerGate.ps1','lab/ssl-vpn-p0/Test-LabServerGate.ps1','lab/ssl-vpn-p0/Test-LabServerBuilderGuard.ps1','lab/ssl-vpn-p0/Test-LabServerMsi.py','lab/ssl-vpn-p0/Test-LabServerPayload.py','lab/ssl-vpn-p0/Test-LabServerPayloadTests.py','lab/ssl-vpn-p0/Test-LabClientMsi.py','lab/ssl-vpn-p0/AuditSignatureVerify.ps1')
}
if(@(& git -C $root status --porcelain -- $sourcePaths).Count){throw 'Commit the release sources before building; unrelated WIP is preserved'}
$buildSourceCommit=(& git -C $root rev-parse HEAD).Trim()
if($OpenVpnCommunityCandidate -and $SourceCommit -cne $buildSourceCommit){throw 'The OpenVPN Community server requires the exact main SourceCommit.'}
if($LabSsl){
 . (Join-Path $root 'shared/packaging/SourceState.ps1')
 $initialLab=Get-KermariaSslLabSourceState -RepositoryRoot $root -ExpectedCommit $SourceCommit -SourcePaths $sourcePaths
 function Get-LabServerInventory {
  $tracked=@(& git -C $root -c core.quotepath=false ls-files -- @sourcePaths)
  if($LASTEXITCODE -ne 0){throw 'SSL LAB source inventory failed.'}
  return @($tracked | Sort-Object -Unique | ForEach-Object {
   $path=Join-Path $root $_
   if(-not (Test-Path -LiteralPath $path -PathType Leaf)){throw 'SSL LAB tracked source absent.'}
   [ordered]@{path=$_;sha256=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash}
  })
 }
 $initialLabFiles=@(Get-LabServerInventory)
}
$bundleLease=$null
try {
if($LabSsl){$bundleLease=[IO.File]::Open($Bundle,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)}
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
if($LabSsl){
 Assert-LabServerSigner $CertificatePath $cert.Thumbprint
 if(-not $SignTool -or -not [IO.Path]::IsPathFullyQualified($SignTool) -or -not (Test-Path -LiteralPath $SignTool -PathType Leaf)){throw 'SSL LAB requires explicit signtool.'}
 Assert-LabServerSignTool $SignTool
 foreach($extension in @($LabWixUiExtension,$LabWixUtilExtension)){
  & $SignTool verify /pa /all $extension
  if($LASTEXITCODE -ne 0){throw 'SSL LAB WiX extension signature verification failed.'}
 }
}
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
if($LabSsl){Assert-LabServerIpsecPins $SiteIpsecRuntimeSha256}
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
if($LabSsl){
 $work=Assert-LabServerWorkPath $root $WorkDirectory $LabBuildId
 if($CargoCacheDirectory){throw 'SSL LAB requires an isolated build cache.'}
 $labRelease=Assert-LabServerReleasePath $root $LabBuildId $false
 $labPending=Assert-LabServerReleasePath $root $LabBuildId $true
}elseif(-not $work.StartsWith((Join-Path $root '.codex')+'\',[StringComparison]::OrdinalIgnoreCase) -or (Test-Path $work)){throw 'Fresh project-local build directory required'}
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
. (Join-Path $PSScriptRoot 'SiteIpsecRuntimeContract.ps1')
foreach($name in $siteIpsecNames){
 $source=Join-Path $siteIpsecRoot $name
 $destination=Join-Path $siteIpsecPayload $name
 $inputFile=[IO.File]::Open($source,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
 try{
  $inputHash=(Get-FileHash -InputStream $inputFile -Algorithm SHA256).Hash
  if($inputHash -ine $SiteIpsecRuntimeSha256[$name]){throw "Site IPsec input hash mismatch: $name"}
  $inputFile.Position=0
  if($name -ceq 'Kermaria.SiteIpsec.exe'){
   Assert-SiteIpsecOwnedTunnelContract -Daemon $inputFile
   $inputFile.Position=0
  }
  $outputFile=[IO.File]::Open($destination,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
  try{$inputFile.CopyTo($outputFile)}finally{$outputFile.Dispose()}
 }finally{$inputFile.Dispose()}
 if((Get-FileHash -LiteralPath $destination -Algorithm SHA256).Hash -ine $SiteIpsecRuntimeSha256[$name]){
  throw "Site IPsec staged hash mismatch: $name"
 }
}
$env:CARGO_TARGET_DIR=if($LabSsl -or $OpenVpnCommunityCandidate){Join-Path $work 'cargo'}else{Join-Path $root '.codex/builds/cargo-commercial-server'}
if($CargoCacheDirectory){
 $cache=[IO.Path]::GetFullPath($CargoCacheDirectory)
 if(-not $cache.StartsWith((Join-Path $root '.codex')+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'Project-local Cargo cache required'}
 $env:CARGO_TARGET_DIR=$cache
}
Push-Location $root
try{
 $engineArgs=@('build','-p','kvp-server','--bin','kvp-server-production','--bin','kvp-commercial-authority','--release','--locked','--offline')
 if($OpenVpnCommunityCandidate){$engineArgs+=@('--features','community-worker')}
 & "$env:USERPROFILE/.cargo/bin/cargo.exe" @engineArgs
 if($LASTEXITCODE){throw 'Server engine compilation failed'}
 & "$env:USERPROFILE/.cargo/bin/cargo.exe" build -p kvp-ipsec --bin kvp-ipsec --release --locked --offline
 if($LASTEXITCODE){throw 'Native IPsec lease helper compilation failed'}
}finally{Pop-Location}
$engine=Join-Path $payload 'engine/kvp-server-production.exe'
Copy-Item -LiteralPath (Join-Path $env:CARGO_TARGET_DIR 'release/kvp-server-production.exe') -Destination $engine -Force
$authority=Join-Path $payload 'engine/kvp-commercial-authority.exe'
Copy-Item -LiteralPath (Join-Path $env:CARGO_TARGET_DIR 'release/kvp-commercial-authority.exe') -Destination $authority -Force
if(-not $LabSsl){& (Join-Path $signingTools 'Sign-Artifacts.ps1') -CertificatePath $CertificatePath -ArtifactPath @($engine,$authority) -TimestampServer $TimestampServer|Out-Null}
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
 $candidateProject=$OpenVpnCommunityCandidate -and $item[1] -in @('api','native-gateway')
 & dotnet publish (Join-Path $root $item[0]) -c Release -r win-x64 --self-contained true --artifacts-path $artifacts -o (Join-Path $payload $item[1]) "-p:Version=$ProductVersion" -p:UseSharedCompilation=false "-p:KermariaOpenVpnCommunityCandidate=$candidateProject"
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
if($LabSsl){
 $webModules=Join-Path $root 'server/web/node_modules'
 Assert-LabServerInputPath $webModules $true
 function Get-LabServerWebInventory {
  $items=@(Get-ChildItem -LiteralPath $webModules -Force -Recurse)
  if(@($items|Where-Object {($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0}).Count){throw 'Redirected Web dependency refused.'}
  $files=@($items|Where-Object {-not $_.PSIsContainer}|Sort-Object FullName)
  if($files.Count -eq 0){throw 'Web dependencies absent.'}
  return @($files|ForEach-Object {[ordered]@{path=[IO.Path]::GetRelativePath($webModules,$_.FullName).Replace('\','/');sha256=(Get-FileHash -LiteralPath $_.FullName).Hash}})
 }
 $initialWeb=@(Get-LabServerWebInventory)
 [IO.File]::WriteAllText((Join-Path $work 'web-dependencies.json'),(ConvertTo-Json -InputObject $initialWeb -Depth 4 -Compress),[Text.UTF8Encoding]::new($false))
}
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
if($LabSsl){
 $auditor=Join-Path $root 'shared/packaging/audit_commercial_payload.py'
 # Inherited bundle and IPsec inputs can already carry the authorized LAB
 # signature. Record the unmodified commercial verdict and require the
 # stricter, certificate-scoped LAB inspection of the complete payload.
 & python -B $auditor $payload --report (Join-Path $work 'payload-before-commercial-audit.json')
 if($LASTEXITCODE -notin @(0,1) -or -not (Test-Path -LiteralPath (Join-Path $work 'payload-before-commercial-audit.json'))){throw 'Commercial audit unavailable.'}
 & python -B $auditor $payload --lab-verified-signatures --report (Join-Path $work 'payload-before-lab-audit.json')
 if($LASTEXITCODE -ne 0){throw 'SSL LAB payload audit failed before signing.'}
}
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
$signFiles=@($owned.FullName + $resign + $siteIpsecBinaries)
if($LabSsl){$signFiles+=@($engine,$authority)}
& (Join-Path $signingTools 'Sign-Artifacts.ps1') -CertificatePath $CertificatePath -ArtifactPath $signFiles -TimestampServer $TimestampServer|Out-Null
if($LabSsl){
 & python -B $auditor $payload --lab-verified-signatures --report (Join-Path $work 'payload-signed-lab-audit.json')
 if($LASTEXITCODE -ne 0){throw 'SSL LAB signed payload audit failed.'}
 & python -B $auditor $payload --report (Join-Path $work 'payload-signed-commercial-audit.json')
 if($LASTEXITCODE -notin @(0,1) -or -not (Test-Path -LiteralPath (Join-Path $work 'payload-signed-commercial-audit.json'))){throw 'Commercial audit unavailable.'}
 $currentLab=Get-KermariaSslLabSourceState -RepositoryRoot $root -ExpectedCommit $SourceCommit -SourcePaths $sourcePaths
 if((Test-Path -LiteralPath $webPublicPath) -ne $initialWebPublicPresent -or $currentLab.unrelatedWipSha256 -cne $initialLab.unrelatedWipSha256 -or
    (($initialLabFiles|ConvertTo-Json -Depth 4 -Compress) -cne ((@(Get-LabServerInventory))|ConvertTo-Json -Depth 4 -Compress)) -or
    ((ConvertTo-Json -InputObject $initialWeb -Depth 4 -Compress) -cne (ConvertTo-Json -InputObject @(Get-LabServerWebInventory) -Depth 4 -Compress))){throw 'Sources, Web dependencies or unrelated WIP changed during SSL LAB build.'}
}
& git -C $root diff --quiet $buildSourceCommit -- $sourcePaths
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
if($OpenVpnCommunityCandidate){
 $nativeGatewayManifest.protocols+='openvpn'
 $nativeGatewayManifest['openVpnCommunityCandidate']=[ordered]@{
  worker='engine/kvp-server-production.exe'; providerPackage='ADMINISTRATOR_PROVISIONED'
 }
}
$siteIpsecManifest=[ordered]@{directory='site-to-site';activation='MANUAL';inputSha256=[ordered]@{}}
foreach($name in $siteIpsecNames){$siteIpsecManifest.inputSha256[$name]=$SiteIpsecRuntimeSha256[$name].ToLowerInvariant()}
$manifest=[ordered]@{schema='kermaria-server-production-candidate-v1';scope='PRODUCTION_TARGET_CANDIDATE';version='1.0.0';productVersion=$ProductVersion;sourceCommit=$buildSourceCommit;baseCrlAndGuardPayloadCommit=$ExpectedPayloadCommit;rebuiltHost=$true;configurationState='EMPTY';dataAdmissionDefault='DENY';defaultNetworkObjectsCreated=$false;nativeGateway=$nativeGatewayManifest;siteToSiteRuntime=$siteIpsecManifest;nativeRuntimeReady=$false;deployment='NO_GO';files=$files}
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
if($LabSsl){
 & python -B $auditor $maintenance --lab-verified-signatures --report (Join-Path $work 'maintenance-signed-lab-audit.json')
 if($LASTEXITCODE -ne 0){throw 'SSL LAB maintenance audit failed.'}
}
& python -B (Join-Path $PSScriptRoot 'payload.py') $payload (Join-Path $work 'Payload.wxs')
if($LASTEXITCODE){throw 'Server MSI file authoring failed'}
$packageWxs=Join-Path $PSScriptRoot 'Package.wxs'
if($LabSsl){
 $generated=Join-Path $work 'Package.SSL-LAB.wxs'
 & python -B (Join-Path $root 'lab/ssl-vpn-p0/Test-LabServerMsi.py') --write-wxs $packageWxs $generated
 if($LASTEXITCODE -ne 0){throw 'SSL LAB WiX generation failed.'}
 & python -B (Join-Path $root 'lab/ssl-vpn-p0/Test-LabServerMsi.py') --check-wxs $generated
 if($LASTEXITCODE -ne 0){throw 'SSL LAB WiX condition invalid.'}
 $packageWxs=$generated
}
$out=Join-Path $work $(if($OpenVpnCommunityCandidate){"Kermaria-VPN-Server-$ProductVersion-x64-LAB-OPENVPN.msi"}elseif($LabSsl){"Kermaria-VPN-Server-$ProductVersion-x64-LAB-SSL.msi"}elseif($LabIpsec){"Kermaria-VPN-Server-$ProductVersion-LAB-IPSEC-$LabBuildId-x64.msi"}else{"Kermaria-VPN-Server-$ProductVersion-x64.msi"})
$uiExtension=if($LabSsl){$LabWixUiExtension}elseif($OpenVpnCommunityCandidate){'WixToolset.UI.wixext/5.0.2'}else{'WixToolset.UI.wixext'}
$utilExtension=if($LabSsl){$LabWixUtilExtension}elseif($OpenVpnCommunityCandidate){'WixToolset.Util.wixext/5.0.2'}else{'WixToolset.Util.wixext'}
$wixArgs=@('build',$packageWxs,(Join-Path $work 'Payload.wxs'),'-arch','x64','-ext',$uiExtension,'-ext',$utilExtension,'-culture','fr-FR',
 '-d',"PayloadDir=$payload",'-d',"MsiVersion=$ProductVersion",'-d',"MaintenanceExe=$maintenanceExe",
 '-d',"ManifestSha256=$manifestHash",'-d',"ManifestSignatureSha256=$manifestSignatureHash",'-d',"ManagementSha256=$managementHash")
if($LabIpsec){$wixArgs+=@('-d','KermariaLabTarget=IPSEC')}
if($OpenVpnCommunityCandidate){$wixArgs+=@('-d','KermariaLabTarget=OPENVPN')}
$wixArgs+=@('-o',$out)
& $WixExe @wixArgs
if($LASTEXITCODE){throw 'Server MSI compilation failed'}
$signatureArgs=@{LiteralPath=$out;Certificate=$cert;HashAlgorithm='SHA256'}
if($TimestampServer){$signatureArgs.TimestampServer=$TimestampServer}
if($LabSsl){
 $argsForSign=@('sign','/fd','SHA256','/sha1',$cert.Thumbprint,'/s','My')
 if($CertificatePath -match '(?i)^Cert:\\LocalMachine\\My\\'){$argsForSign+='/sm'}
 if($TimestampServer){$argsForSign+=@('/tr',$TimestampServer,'/td','SHA256')}
 $argsForSign+=$out
 & $SignTool @argsForSign
 if($LASTEXITCODE -ne 0){throw 'SSL LAB MSI signing failed.'}
 & $SignTool verify /pa /all $out
 if($LASTEXITCODE -ne 0){throw 'SSL LAB MSI signature verification failed.'}
 $signature=Get-AuthenticodeSignature -LiteralPath $out
}else{$signature=Set-AuthenticodeSignature @signatureArgs}
if($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Thumbprint -ne $cert.Thumbprint -or
   ($TimestampServer -and $null -eq $signature.TimeStamperCertificate)){throw 'Server MSI signing or requested timestamp failed'}
if($LabSsl){
 $verifiedSigner=Get-KermariaCodeSigningCertificate -CertificatePath $CertificatePath -ForbiddenReleaseMarker $markers
 if($verifiedSigner.Thumbprint -cne $signature.SignerCertificate.Thumbprint){throw 'SSL LAB post-signature chain identity mismatch.'}
}
Test-ReleaseNeutrality $out
$inspection=$null
if($LabSsl){
 & python -B (Join-Path $root 'lab/ssl-vpn-p0/Test-LabServerMsi.py') $out $ProductVersion
 if($LASTEXITCODE -ne 0){throw 'SSL LAB post-signature MSI tables invalid.'}
 $extract=Join-Path $work 'msi-inspection'
 & $WixExe msi decompile $out -o (Join-Path $work 'msi-inspection.wxs') -x $extract
 if($LASTEXITCODE -ne 0){throw 'SSL LAB MSI extraction failed.'}
 $mappingFile=Join-Path $work 'payload-mapping.json'
 & python -B (Join-Path $root 'lab/ssl-vpn-p0/Test-LabServerPayload.py') $work $SourceCommit $manifestHash $manifestSignatureHash $mappingFile
 if($LASTEXITCODE -ne 0){throw 'SSL LAB MSI extracted ID/path/hash mapping invalid.'}
 $mapping=Get-Content -LiteralPath $mappingFile -Raw | ConvertFrom-Json
 if($mapping.schema -cne 'kermaria-ssl-server-msi-map-v1' -or $mapping.verdict -cne 'MATCH' -or $mapping.installedPathMapping -cne 'MATCH' -or
    $mapping.sourceCommit -cne $SourceCommit -or $mapping.payloadCount -ne $files.Count -or $mapping.manifestFiles -ne 2 -or
    $mapping.extractedCount -ne ($files.Count+2)){throw 'SSL LAB MSI mapping report invalid.'}
 if((Get-FileHash -LiteralPath (Join-Path $extract 'Binary/ServerMsiMaintenance')).Hash -cne (Get-FileHash -LiteralPath $maintenanceExe).Hash){throw 'SSL LAB maintenance extraction mismatch.'}
 $inspection=[ordered]@{schema='kermaria-ssl-server-msi-inspection-v1';phase='after_signature_and_extraction';payloadCount=$files.Count;
  extractedCount=$mapping.extractedCount;manifestFiles=2;payloadIdPathHash='MATCH';payloadMappingSha256=(Get-FileHash -LiteralPath $mappingFile).Hash;
  maintenanceBinary='MATCH';msiSha256=(Get-FileHash -LiteralPath $out).Hash;
  hostCondition='ComputerName = "KVP-P0-SERVER"';nativeTestsPerformed=$false}
 $inspection|ConvertTo-Json -Depth 6|Set-Content -LiteralPath (Join-Path $work 'msi-inspection.json') -Encoding utf8
 $finalLab=Get-KermariaSslLabSourceState -RepositoryRoot $root -ExpectedCommit $SourceCommit -SourcePaths $sourcePaths
 if((Test-Path -LiteralPath $webPublicPath) -ne $initialWebPublicPresent -or $finalLab.unrelatedWipSha256 -cne $initialLab.unrelatedWipSha256 -or
    (($initialLabFiles|ConvertTo-Json -Depth 4 -Compress) -cne ((@(Get-LabServerInventory))|ConvertTo-Json -Depth 4 -Compress)) -or
    ((ConvertTo-Json -InputObject $initialWeb -Depth 4 -Compress) -cne (ConvertTo-Json -InputObject @(Get-LabServerWebInventory) -Depth 4 -Compress))){throw 'SSL LAB sources, Web dependencies or unrelated WIP changed during inspection.'}
}
$provenance=[ordered]@{
 file=[IO.Path]::GetFileName($out);sha256=(Get-FileHash $out).Hash
 baseCrlAndGuardPayloadCommit=$ExpectedPayloadCommit;rebuiltHost=$true;engineApiWebSetupAndHostCommit=$manifest.sourceCommit
 engineSha256=(Get-FileHash $engine).Hash;manifestSha256=(Get-FileHash $manifestPath).Hash;manifestDetachedCms=$true
 bundleSha256=$ExpectedBundleSha256;installationMode='EMPTY_WITH_LOCAL_ADMIN_WIZARD'
 receiptRequired=$false;domainRequired=$false;serviceStarts='AfterExplicitWizardConfiguration'
 managementStartup='AutomaticAtWindowsBoot';managementStartsAfterInstall=$true;engineStartupAtWindowsBoot='DisabledUntilAuthorized'
 passwordOnCommandLine=$false;nativeGateway=$nativeGatewayManifest;siteToSiteRuntime=$siteIpsecManifest;nativeTestsPerformed=$false
}
if($LabIpsec){$provenance['deliveryScope']='LAB_IPSEC_ONLY';$provenance['labBuildId']=$LabBuildId;$provenance['sourceBranch']=$branch}
if($OpenVpnCommunityCandidate){
 $provenance['deliveryScope']='LAB_OPENVPN_ONLY_NOT_PUBLISHED'
 $provenance['publicationPerformed']=$false
 $provenance['manifestSignatureSha256']=$manifestSignatureHash
}
if($LabSsl){
 $provenance['deliveryScope']='LAB_SSL_ONLY_NOT_PUBLISHED';$provenance['labBuildId']=$LabBuildId
 $provenance['labOnly']=$true;$provenance['publicationPerformed']=$false;$provenance['productVersion']=$ProductVersion;$provenance['sourceCommit']=$buildSourceCommit
 $provenance['sourceBranch']=$branch;$provenance['productSourceClean']=$true
 $provenance['unrelatedWipSha256']=$initialLab.unrelatedWipSha256;$provenance['sourceFiles']=$initialLabFiles
 $provenance['expectedServerComputer']='KVP-P0-SERVER';$provenance['serverGuidHistorical']='fde67366-90b7-412e-a5ed-c056b5071df2'
 $provenance['serverGuidAttested']=$false;$provenance['ipsecIntegration']='NOT_INTEGRATED_NOT_QUALIFIED'
 $provenance['labReleaseRelativePath']="Releases/Serveur/1.0.55/LAB_ONLY/$LabBuildId"
 $provenance['labReleaseIntent']='COPY_ONLY_AFTER_VERIFICATION';$provenance['officialPublicationPerformed']=$false
 $provenance['runtimeManifestScope']=$manifest.scope;$provenance['runtimeManifestRole']='RUNTIME_COMPATIBILITY_NOT_DISTRIBUTION_AUTHORIZATION'
 $provenance['signerThumbprint']=$cert.Thumbprint;$provenance['commercialSignatureNeutral']=$false
 $provenance['wixExeSha256']=(Get-FileHash -LiteralPath $WixExe).Hash
 $provenance['wixUiExtensionSha256']=(Get-FileHash -LiteralPath $LabWixUiExtension).Hash
 $provenance['wixUtilExtensionSha256']=(Get-FileHash -LiteralPath $LabWixUtilExtension).Hash
 $provenance['webDependenciesSha256']=(Get-FileHash -LiteralPath (Join-Path $work 'web-dependencies.json')).Hash
 $provenance['webDependenciesVerification']='HASH_INVENTORY_NOT_NPM_INTEGRITY'
 $provenance['admissionCapability']='KVP4_NOT_TESTED_BY_PACKAGING';$provenance['msiInspectionSha256']=(Get-FileHash (Join-Path $work 'msi-inspection.json')).Hash
 $provenance['payloadMappingSha256']=(Get-FileHash -LiteralPath $mappingFile).Hash
 $provenance['manifestSignatureSha256']=$manifestSignatureHash;$provenance['generatedLabWixSha256']=(Get-FileHash -LiteralPath $packageWxs).Hash
 foreach($auditName in @('payload-before-commercial-audit.json','payload-before-lab-audit.json','payload-signed-lab-audit.json','payload-signed-commercial-audit.json','maintenance-signed-lab-audit.json')){
  $audit=Get-Content -LiteralPath (Join-Path $work $auditName) -Raw | ConvertFrom-Json
  if($audit.schema -cne 'kermaria-commercial-payload-audit-v1' -or $audit.knownValueGate -notin @('PASS','FAIL')){throw 'SSL LAB audit report invalid.'}
  if($auditName -like '*-lab-audit.json' -and ($audit.knownValueGate -cne 'PASS' -or $audit.auditMode -cne 'LAB_ONLY_VERIFIED_CERTIFICATES')){throw 'SSL LAB audit gate failed.'}
  $provenance[$auditName]=[ordered]@{sha256=(Get-FileHash -LiteralPath (Join-Path $work $auditName)).Hash;verdict=$audit.knownValueGate}
 }
 Assert-LabServerProvenance $provenance $SourceCommit $LabBuildId $cert.Thumbprint
}
if($LabSsl){$provenance|ConvertTo-Json -Depth 8|Set-Content (Join-Path $work 'provenance.json')}
else{$provenance|ConvertTo-Json -Depth 5|Set-Content (Join-Path $work 'provenance.json')}
if($OpenVpnCommunityCandidate){
 $extract=Join-Path $work 'msi-inspection'
 & $WixExe msi decompile $out -o (Join-Path $work 'msi-inspection.wxs') -x $extract
 if($LASTEXITCODE -ne 0){throw 'OpenVPN Community server MSI extraction failed.'}
 & python -B (Join-Path $root 'shared/packaging/Test-OpenVpnMsiExtraction.py') server $work $ProductVersion $buildSourceCommit
 if($LASTEXITCODE -ne 0){throw 'OpenVPN Community server MSI extraction verification failed.'}
 & git -C $root diff --quiet $buildSourceCommit -- $sourcePaths
 if($LASTEXITCODE -ne 0 -or @(& git -C $root status --porcelain -- $sourcePaths).Count){
  throw 'Server sources changed during OpenVPN Community inspection.'
 }
}
if($LabSsl){
 $lastLab=Get-KermariaSslLabSourceState -RepositoryRoot $root -ExpectedCommit $SourceCommit -SourcePaths $sourcePaths
 if($lastLab.unrelatedWipSha256 -cne $initialLab.unrelatedWipSha256 -or
    (($initialLabFiles|ConvertTo-Json -Depth 4 -Compress) -cne ((@(Get-LabServerInventory))|ConvertTo-Json -Depth 4 -Compress)) -or
    ((ConvertTo-Json -InputObject $initialWeb -Depth 4 -Compress) -cne (ConvertTo-Json -InputObject @(Get-LabServerWebInventory) -Depth 4 -Compress)) -or
    (Get-FileHash -LiteralPath $out -Algorithm SHA256).Hash -cne $provenance.sha256 -or
    (Get-AuthenticodeSignature -LiteralPath $out).Status -ne 'Valid'){throw 'SSL LAB final source or MSI verification failed.'}
 if((Get-FileHash -LiteralPath $WixExe).Hash -cne '69F845C25BD485C9DB93B9D6020F4B69CC63DBB2DCAE64091EFF4AC54F67F22A' -or
    (Get-FileHash -LiteralPath $SignTool).Hash -cne '010B6A17FD7803E3FC74AF1F2E89BBD2BD225AAB5F3368F4ED7D7EA4A09EB287' -or
    (Get-AuthenticodeSignature -LiteralPath $SignTool).Status -ne 'Valid' -or
    (Get-FileHash -LiteralPath $wireGuardDll).Hash -cne $wireGuardHash -or
    (Get-FileHash -LiteralPath $wireGuardLicense).Hash -cne '899D95154986F755D02FEA5DA6781C6054C83F8B1D32BF28EADEB9FBCE0E9003' -or
    (Get-AuthenticodeSignature -LiteralPath $wireGuardDll).Status -ne 'Valid'){throw 'SSL LAB tool or SDK changed during build.'}
 Assert-LabServerWixExtension $LabWixUiExtension '5CE7F958B6A2B57BCB98C19615C5A3DA46976A6E78A6AF055FDEF99E9E9E8F06'
 Assert-LabServerWixExtension $LabWixUtilExtension 'C76CD00E8800CF785FF3CFFD2ED3475915B487C7A3D441A266175CDC326912EB'
 foreach($extension in @($LabWixUiExtension,$LabWixUtilExtension)){
  & $SignTool verify /pa /all $extension
  if($LASTEXITCODE -ne 0){throw 'SSL LAB final WiX extension signature verification failed.'}
 }
}
if($LabSsl){
 # LAB delivery is separate from -Publish and never replaces an existing run.
 $labRelease=Assert-LabServerReleasePath $root $LabBuildId $false
 $labPending=Assert-LabServerReleasePath $root $LabBuildId $true
 $releaseBase=[IO.Path]::GetDirectoryName($labRelease)
 [void][IO.Directory]::CreateDirectory($releaseBase)
 Assert-LabServerInputPath $releaseBase $true
 $labRelease=Assert-LabServerReleasePath $root $LabBuildId $false
 $labPending=Assert-LabServerReleasePath $root $LabBuildId $true
 [void](New-Item -ItemType Directory -Path $labPending -ErrorAction Stop)
 Assert-LabServerInputPath $labPending $true
 $delivery=@(
  @{name=[IO.Path]::GetFileName($out);source=$out},
  @{name='provenance.json';source=(Join-Path $work 'provenance.json')},
  @{name='manifest.json';source=$manifestPath},@{name='manifest.p7s';source=$manifestSignature},
  @{name='msi-inspection.json';source=(Join-Path $work 'msi-inspection.json')},
  @{name='payload-mapping.json';source=$mappingFile},
  @{name='web-dependencies.json';source=(Join-Path $work 'web-dependencies.json')},
  @{name='Package.SSL-LAB.wxs';source=$packageWxs},
  @{name='payload-before-commercial-audit.json';source=(Join-Path $work 'payload-before-commercial-audit.json')},
  @{name='payload-before-lab-audit.json';source=(Join-Path $work 'payload-before-lab-audit.json')},
  @{name='payload-signed-lab-audit.json';source=(Join-Path $work 'payload-signed-lab-audit.json')},
  @{name='payload-signed-commercial-audit.json';source=(Join-Path $work 'payload-signed-commercial-audit.json')},
  @{name='maintenance-signed-lab-audit.json';source=(Join-Path $work 'maintenance-signed-lab-audit.json')}
 )
 $provenancePath=Join-Path $work 'provenance.json'
 $writtenProvenance=Get-Content -LiteralPath $provenancePath -Raw | ConvertFrom-Json -AsHashtable
 Assert-LabServerProvenance $writtenProvenance $SourceCommit $LabBuildId $cert.Thumbprint
 Assert-LabServerProvenanceExact $provenance $writtenProvenance
 $expectedDelivery=@{
  ([IO.Path]::GetFileName($out))=$provenance.sha256
  'provenance.json'=(Get-FileHash -LiteralPath $provenancePath -Algorithm SHA256).Hash
  'manifest.json'=$manifestHash;'manifest.p7s'=$manifestSignatureHash
  'msi-inspection.json'=$provenance.msiInspectionSha256;'payload-mapping.json'=$provenance.payloadMappingSha256
  'web-dependencies.json'=$provenance.webDependenciesSha256;'Package.SSL-LAB.wxs'=$provenance.generatedLabWixSha256
 }
 foreach($auditName in @('payload-before-commercial-audit.json','payload-before-lab-audit.json','payload-signed-lab-audit.json','payload-signed-commercial-audit.json','maintenance-signed-lab-audit.json')){
  $expectedDelivery[$auditName]=$provenance[$auditName].sha256
 }
 if($expectedDelivery.Count -ne $delivery.Count){throw 'SSL LAB delivery inventory differs from provenance.'}
 $copyHashes=@{}
 foreach($item in $delivery){
  if($item.name -cnotmatch '^[A-Za-z0-9._-]+$' -or $copyHashes.ContainsKey($item.name) -or
     -not $expectedDelivery.ContainsKey($item.name) -or $expectedDelivery[$item.name] -notmatch '^[A-Fa-f0-9]{64}$'){throw 'Invalid or duplicate SSL LAB delivery file.'}
  $copyHashes[$item.name]=Copy-LabServerFile $item.source (Join-Path $labPending $item.name)
  if($copyHashes[$item.name] -cne $expectedDelivery[$item.name]){throw 'SSL LAB delivery artifact differs from recorded provenance.'}
 }
 Assert-LabServerDeliveryHashes $expectedDelivery $copyHashes
 $stagedMsi=Join-Path $labPending ([IO.Path]::GetFileName($out))
 if($copyHashes[[IO.Path]::GetFileName($out)] -cne $provenance.sha256){throw 'SSL LAB staged MSI hash differs from provenance.'}
 $stagedSignature=Get-AuthenticodeSignature -LiteralPath $stagedMsi
 if($stagedSignature.Status -ne 'Valid' -or $stagedSignature.SignerCertificate.Thumbprint -cne $cert.Thumbprint){throw 'SSL LAB staged MSI signature invalid.'}
 Assert-LabServerSignTool $SignTool
 & $SignTool verify /pa /all $stagedMsi
 if($LASTEXITCODE -ne 0){throw 'SSL LAB staged MSI verification failed.'}
 $copySigner=Get-KermariaCodeSigningCertificate -CertificatePath $CertificatePath -ForbiddenReleaseMarker $markers
 if($copySigner.Thumbprint -cne $cert.Thumbprint){throw 'SSL LAB staged signer chain mismatch.'}
 $beforeDelivery=Get-KermariaSslLabSourceState -RepositoryRoot $root -ExpectedCommit $SourceCommit -SourcePaths $sourcePaths
 if($beforeDelivery.unrelatedWipSha256 -cne $initialLab.unrelatedWipSha256 -or
    (($initialLabFiles|ConvertTo-Json -Depth 4 -Compress) -cne ((@(Get-LabServerInventory))|ConvertTo-Json -Depth 4 -Compress)) -or
    ((ConvertTo-Json -InputObject $initialWeb -Depth 4 -Compress) -cne (ConvertTo-Json -InputObject @(Get-LabServerWebInventory) -Depth 4 -Compress))){throw 'SSL LAB inputs changed before delivery.'}
 Assert-LabServerInputPath $labPending $true
 $labRelease=Assert-LabServerReleasePath $root $LabBuildId $false
 [IO.Directory]::Move($labPending,$labRelease)
 Assert-LabServerInputPath $labRelease $true
 foreach($name in $copyHashes.Keys){
  $copied=Join-Path $labRelease $name
  Assert-LabServerInputPath $copied $false
  if((Get-FileHash -LiteralPath $copied -Algorithm SHA256).Hash -cne $copyHashes[$name]){throw 'SSL LAB delivered artifact hash mismatch; preserve output.'}
 }
 $deliveredMsi=Join-Path $labRelease ([IO.Path]::GetFileName($out))
 $deliveredSignature=Get-AuthenticodeSignature -LiteralPath $deliveredMsi
 if($deliveredSignature.Status -ne 'Valid' -or $deliveredSignature.SignerCertificate.Thumbprint -cne $cert.Thumbprint){throw 'SSL LAB delivered MSI signature invalid; preserve output.'}
 Assert-LabServerSignTool $SignTool
 & $SignTool verify /pa /all $deliveredMsi
 if($LASTEXITCODE -ne 0){throw 'SSL LAB delivered MSI verification failed; preserve output.'}
 $deliveredSigner=Get-KermariaCodeSigningCertificate -CertificatePath $CertificatePath -ForbiddenReleaseMarker $markers
 if($deliveredSigner.Thumbprint -cne $cert.Thumbprint){throw 'SSL LAB delivered signer chain mismatch; preserve output.'}
 $afterDelivery=Get-KermariaSslLabSourceState -RepositoryRoot $root -ExpectedCommit $SourceCommit -SourcePaths $sourcePaths
 if((Test-Path -LiteralPath $webPublicPath) -ne $initialWebPublicPresent -or $afterDelivery.unrelatedWipSha256 -cne $initialLab.unrelatedWipSha256 -or
    (($initialLabFiles|ConvertTo-Json -Depth 4 -Compress) -cne ((@(Get-LabServerInventory))|ConvertTo-Json -Depth 4 -Compress)) -or
    ((ConvertTo-Json -InputObject $initialWeb -Depth 4 -Compress) -cne (ConvertTo-Json -InputObject @(Get-LabServerWebInventory) -Depth 4 -Compress))){throw 'SSL LAB inputs changed during delivery; preserve output.'}
 $deliveryProof=[ordered]@{schema='kermaria-ssl-server-lab-delivery-v1';scope='LAB_SSL_ONLY_NOT_PUBLISHED';
  verifiedUtc=[DateTimeOffset]::UtcNow.ToString('o');sourceCommit=$SourceCommit;buildId=$LabBuildId;releaseRelativePath=$provenance.labReleaseRelativePath;
  msi=[IO.Path]::GetFileName($deliveredMsi);msiSha256=(Get-FileHash -LiteralPath $deliveredMsi).Hash;
  signature=$deliveredSignature.Status.ToString();signerThumbprint=$deliveredSignature.SignerCertificate.Thumbprint;
  signerChain='ONLINE_ENTIRE_CHAIN_VERIFIED';signtool='VERIFY_PA_ALL_PASS';files=$copyHashes;
  nativeTestsPerformed=$false;labDeliveryPerformed=$true;officialPublicationPerformed=$false}
 $proofBytes=[Text.UTF8Encoding]::new($false).GetBytes((ConvertTo-Json -InputObject $deliveryProof -Depth 8))
 $proofFile=[IO.File]::Open((Join-Path $labRelease 'delivery-verification.json'),[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
 try{$proofFile.Write($proofBytes,0,$proofBytes.Length);$proofFile.Flush($true)}finally{$proofFile.Dispose()}
 if((Get-FileHash -LiteralPath (Join-Path $labRelease 'delivery-verification.json')).Hash -cne [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($proofBytes))){throw 'SSL LAB delivery proof readback mismatch; preserve output.'}
}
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
if($LabSsl){$deliveredMsi}else{$out}
} finally { if($bundleLease){$bundleLease.Dispose()} }
