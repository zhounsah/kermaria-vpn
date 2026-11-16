#requires -Version 7.2
param([Parameter(Mandatory)][string]$Bundle,[Parameter(Mandatory)][string]$ExpectedBundleSha256,
 [Parameter(Mandatory)][string]$ExpectedPayloadCommit,[Parameter(Mandatory)][string]$CertificatePath,
 [Parameter(Mandatory)][string]$WorkDirectory,[Parameter(Mandatory)][string]$WixExe,
 [ValidatePattern('^[0-9]+\.[0-9]+\.[0-9]+$')][string]$ProductVersion='1.0.2')
$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '../../..')).Path
if((& git -C $root branch --show-current).Trim() -cne 'main'){throw 'Main required'}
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
# The immutable ZIP supplies unchanged engine/CRL assets. Rebuild API, Web and
# setup from main; do not ship its old manifest over modified payload files.
Add-Type -AssemblyName System.IO.Compression.FileSystem
$archive=[IO.Compression.ZipFile]::OpenRead($Bundle)
try{foreach($entry in $archive.Entries){
 if($entry.FullName.EndsWith('/') -or $entry.FullName -in @('manifest.json','manifest.p7s') -or $entry.FullName.StartsWith('install/') -or $entry.FullName.StartsWith('api/wwwroot/')){continue}
 $target=[IO.Path]::GetFullPath((Join-Path $payload $entry.FullName))
 if(-not $target.StartsWith($payload+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'Archive path escapes payload'}
 New-Item -ItemType Directory -Force ([IO.Path]::GetDirectoryName($target))|Out-Null
 $from=$entry.Open();try{$to=[IO.File]::Open($target,'CreateNew','Write','None');try{$from.CopyTo($to)}finally{$to.Dispose()}}finally{$from.Dispose()}
}}finally{$archive.Dispose()}
foreach($item in @(@('server/control-api/Kermaria.CommercialHost/CommercialHost.csproj','api'),@('server/production-edition/Setup/Setup.csproj','setup'))){
 & dotnet publish (Join-Path $root $item[0]) -c Release -r win-x64 --self-contained true --artifacts-path (Join-Path $work ('build-'+$item[1])) -o (Join-Path $payload $item[1]) "-p:Version=$ProductVersion" -p:UseSharedCompilation=false
 if($LASTEXITCODE){throw 'Server wizard publication failed'}
}
$web=Join-Path $work 'wwwroot'
Push-Location (Join-Path $root 'server/web')
try{& npm run build -- --outDir $web;if($LASTEXITCODE){throw 'Server Web publication failed'}}finally{Pop-Location}
Copy-Item -LiteralPath $web -Destination (Join-Path $payload 'api/wwwroot') -Recurse
$owned=@(Get-ChildItem (Join-Path $payload 'api'),(Join-Path $payload 'setup') -Recurse -File|Where-Object{$_.Name -match '^Kermaria\..*\.(dll|exe)$'})
& (Join-Path $root 'server/control-api/prod-standby-package/Sign-Artifacts.ps1') -CertificatePath $CertificatePath -ArtifactPath @($owned.FullName)|Out-Null
& python -B (Join-Path $PSScriptRoot 'payload.py') $payload (Join-Path $work 'Payload.wxs')
if($LASTEXITCODE){throw 'Server MSI file authoring failed'}
$out=Join-Path $work "Kermaria-VPN-Server-$ProductVersion-x64.msi"
& $WixExe build (Join-Path $PSScriptRoot 'Package.wxs') (Join-Path $work 'Payload.wxs') -arch x64 -ext WixToolset.UI.wixext -ext WixToolset.Util.wixext -culture fr-FR -d "PayloadDir=$payload" -d "MsiVersion=$ProductVersion" -o $out
if($LASTEXITCODE){throw 'Server MSI compilation failed'}
$signature=Set-AuthenticodeSignature -LiteralPath $out -Certificate $cert -HashAlgorithm SHA256
if($signature.Status -ne 'Valid'){throw 'Server MSI signing failed'}
[ordered]@{file=$out;sha256=(Get-FileHash $out).Hash;baseEnginePayloadCommit=$ExpectedPayloadCommit;apiWebAndSetupCommit=(& git -C $root rev-parse HEAD).Trim();bundleSha256=$ExpectedBundleSha256;installationMode='EMPTY_WITH_LOCAL_ADMIN_WIZARD';receiptRequired=$false;domainRequired=$false;serviceStarts='AfterExplicitWizardConfiguration';passwordOnCommandLine=$false;nativeTestsPerformed=$false}|ConvertTo-Json|Set-Content (Join-Path $work 'provenance.json')
$out
