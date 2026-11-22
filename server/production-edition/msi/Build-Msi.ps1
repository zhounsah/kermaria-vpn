#requires -Version 7.2
param([Parameter(Mandatory)][string]$Bundle,[Parameter(Mandatory)][string]$ExpectedBundleSha256,
 [Parameter(Mandatory)][string]$ExpectedPayloadCommit,[Parameter(Mandatory)][string]$CertificatePath,
 [Parameter(Mandatory)][string]$WorkDirectory,[Parameter(Mandatory)][string]$WixExe,[string]$CargoCacheDirectory,
 [ValidatePattern('^[0-9]+\.[0-9]+\.[0-9]+$')][string]$ProductVersion='1.0.11',[switch]$Publish)
$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '../../..')).Path
if((& git -C $root branch --show-current).Trim() -cne 'main'){throw 'Main required'}
$sourcePaths=@('crates','shared/Kermaria.Configuration','shared/packaging','server/control-api/Kermaria.CommercialHost','server/control-api/Kermaria.ControlApi','server/production-edition','server/web/src','server/web/package.json','server/web/package-lock.json','Cargo.toml','Cargo.lock')
if(@(& git -C $root status --porcelain -- $sourcePaths).Count){throw 'Commit the release sources before building; unrelated WIP is preserved'}
if((Get-FileHash -LiteralPath $Bundle).Hash -ine $ExpectedBundleSha256){throw 'Pinned server ZIP mismatch'}
$cert=Get-Item -LiteralPath $CertificatePath
& (Join-Path $PSScriptRoot '../Verify-ProductionBundle.ps1') -Bundle $Bundle -ExpectedCommit $ExpectedPayloadCommit -ExpectedSignerCertificateSha256 $cert.GetCertHashString('SHA256')|Out-Null
$work=[IO.Path]::GetFullPath($WorkDirectory)
if(-not $work.StartsWith((Join-Path $root '.codex')+'\',[StringComparison]::OrdinalIgnoreCase) -or (Test-Path $work)){throw 'Fresh project-local build directory required'}
New-Item -ItemType Directory $work|Out-Null
. (Join-Path $root 'shared/packaging/NeutralBuildEnvironment.ps1')
Set-KermariaNeutralBuildEnvironment -RepositoryRoot $root
$env:DOTNET_CLI_HOME=Join-Path $work 'dotnet-home';$env:TEMP=Join-Path $work 'tmp';$env:TMP=$env:TEMP
New-Item -ItemType Directory -Force $env:TEMP,$env:DOTNET_CLI_HOME|Out-Null
$payload=Join-Path $work 'payload';New-Item -ItemType Directory $payload|Out-Null
# The immutable ZIP supplies unchanged CRL/guard assets. Rebuild engine, API, Web and
# setup and the service host from main; do not ship its old manifest over modified payload files.
Add-Type -AssemblyName System.IO.Compression.FileSystem
$archive=[IO.Compression.ZipFile]::OpenRead($Bundle)
try{foreach($entry in $archive.Entries){
 if($entry.FullName.EndsWith('/') -or $entry.FullName -in @('manifest.json','manifest.p7s') -or $entry.FullName.StartsWith('install/') -or $entry.FullName.StartsWith('api/wwwroot/')){continue}
 $target=[IO.Path]::GetFullPath((Join-Path $payload $entry.FullName))
 if(-not $target.StartsWith($payload+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'Archive path escapes payload'}
 New-Item -ItemType Directory -Force ([IO.Path]::GetDirectoryName($target))|Out-Null
 $from=$entry.Open();try{$to=[IO.File]::Open($target,'CreateNew','Write','None');try{$from.CopyTo($to)}finally{$to.Dispose()}}finally{$from.Dispose()}
}}finally{$archive.Dispose()}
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
}finally{Pop-Location}
$engine=Join-Path $payload 'engine/kvp-server-production.exe'
Copy-Item -LiteralPath (Join-Path $env:CARGO_TARGET_DIR 'release/kvp-server-production.exe') -Destination $engine -Force
$authority=Join-Path $payload 'engine/kvp-commercial-authority.exe'
Copy-Item -LiteralPath (Join-Path $env:CARGO_TARGET_DIR 'release/kvp-commercial-authority.exe') -Destination $authority -Force
& (Join-Path $root 'server/control-api/prod-standby-package/Sign-Artifacts.ps1') -CertificatePath $CertificatePath -ArtifactPath @($engine,$authority)|Out-Null
foreach($item in @(@('server/control-api/Kermaria.CommercialHost/CommercialHost.csproj','api'),@('server/production-edition/Setup/Setup.csproj','setup'),@('server/production-edition/Host/ProductionHost.csproj','host'))){
 & dotnet publish (Join-Path $root $item[0]) -c Release -r win-x64 --self-contained true --artifacts-path (Join-Path $work ('build-'+$item[1])) -o (Join-Path $payload $item[1]) "-p:Version=$ProductVersion" -p:UseSharedCompilation=false
 if($LASTEXITCODE){throw 'Server wizard publication failed'}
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
$owned=@(Get-ChildItem (Join-Path $payload 'api'),(Join-Path $payload 'setup'),(Join-Path $payload 'host') -Recurse -File|Where-Object{$_.Name -match '^Kermaria\..*\.(dll|exe)$'})
& (Join-Path $root 'server/control-api/prod-standby-package/Sign-Artifacts.ps1') -CertificatePath $CertificatePath -ArtifactPath @($owned.FullName)|Out-Null
# Bind the actual rebuilt payload, including the engine, to a fresh signed
# runtime manifest. The v1 host protocol version is independent of MSI version.
$files=@(Get-ChildItem $payload -Recurse -File|Sort-Object FullName|ForEach-Object{
 [ordered]@{path=[IO.Path]::GetRelativePath($payload,$_.FullName).Replace('\','/');bytes=$_.Length;sha256=(Get-FileHash $_.FullName).Hash.ToLowerInvariant()}
})
$manifest=[ordered]@{schema='kermaria-server-production-candidate-v1';scope='PRODUCTION_TARGET_CANDIDATE';version='1.0.0';productVersion=$ProductVersion;sourceCommit=(& git -C $root rev-parse HEAD).Trim();baseCrlAndGuardPayloadCommit=$ExpectedPayloadCommit;rebuiltHost=$true;configurationState='EMPTY';dataAdmissionDefault='DENY';defaultNetworkObjectsCreated=$false;nativeRuntimeReady=$false;deployment='NO_GO';files=$files}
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
[IO.File]::WriteAllBytes((Join-Path $payload 'manifest.p7s'),$cms.Encode())
& python -B (Join-Path $PSScriptRoot 'payload.py') $payload (Join-Path $work 'Payload.wxs')
if($LASTEXITCODE){throw 'Server MSI file authoring failed'}
$out=Join-Path $work "Kermaria-VPN-Server-$ProductVersion-x64.msi"
& $WixExe build (Join-Path $PSScriptRoot 'Package.wxs') (Join-Path $work 'Payload.wxs') -arch x64 -ext WixToolset.UI.wixext -ext WixToolset.Util.wixext -culture fr-FR -d "PayloadDir=$payload" -d "MsiVersion=$ProductVersion" -o $out
if($LASTEXITCODE){throw 'Server MSI compilation failed'}
$signature=Set-AuthenticodeSignature -LiteralPath $out -Certificate $cert -HashAlgorithm SHA256
if($signature.Status -ne 'Valid'){throw 'Server MSI signing failed'}
[ordered]@{file=[IO.Path]::GetFileName($out);sha256=(Get-FileHash $out).Hash;baseCrlAndGuardPayloadCommit=$ExpectedPayloadCommit;rebuiltHost=$true;engineApiWebSetupAndHostCommit=(& git -C $root rev-parse HEAD).Trim();engineSha256=(Get-FileHash $engine).Hash;manifestSha256=(Get-FileHash $manifestPath).Hash;manifestDetachedCms=$true;bundleSha256=$ExpectedBundleSha256;installationMode='EMPTY_WITH_LOCAL_ADMIN_WIZARD';receiptRequired=$false;domainRequired=$false;serviceStarts='AfterExplicitWizardConfiguration';passwordOnCommandLine=$false;nativeTestsPerformed=$false}|ConvertTo-Json|Set-Content (Join-Path $work 'provenance.json')
if($Publish){
 $release=Join-Path $root 'Releases';New-Item -ItemType Directory -Force $release|Out-Null
 $destination=Join-Path $release ([IO.Path]::GetFileName($out))
 foreach($file in @($destination,($destination+'.sha256'),($destination+'.provenance.json'))){if(Test-Path -LiteralPath $file){throw 'Release destination already exists; historical releases are preserved'}}
 Copy-Item -LiteralPath $out -Destination $destination
 if((Get-FileHash $destination).Hash -cne (Get-FileHash $out).Hash -or (Get-AuthenticodeSignature $destination).Status -ne 'Valid'){throw 'Published MSI integrity verification failed'}
 ((Get-FileHash $destination).Hash+'  '+[IO.Path]::GetFileName($destination))|Set-Content -LiteralPath ($destination+'.sha256')
 Copy-Item -LiteralPath (Join-Path $work 'provenance.json') -Destination ($destination+'.provenance.json')
 $destination
}
$out
