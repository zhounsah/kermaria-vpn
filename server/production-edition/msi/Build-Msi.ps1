#requires -Version 7.2
param([Parameter(Mandatory)][string]$Bundle,[Parameter(Mandatory)][string]$ExpectedBundleSha256,
 [Parameter(Mandatory)][string]$ExpectedPayloadCommit,[Parameter(Mandatory)][string]$CertificatePath,
 [Parameter(Mandatory)][string]$WorkDirectory,[Parameter(Mandatory)][string]$WixExe)
$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '../../..')).Path
if((& git -C $root branch --show-current).Trim() -cne 'main'){throw 'Main required'}
if((Get-FileHash -LiteralPath $Bundle).Hash -ine $ExpectedBundleSha256){throw 'Pinned server ZIP mismatch'}
$cert=Get-Item -LiteralPath $CertificatePath
& (Join-Path $PSScriptRoot '../Verify-ProductionBundle.ps1') -Bundle $Bundle -ExpectedCommit $ExpectedPayloadCommit -ExpectedSignerCertificateSha256 $cert.GetCertHashString('SHA256')|Out-Null
$work=[IO.Path]::GetFullPath($WorkDirectory)
if(-not $work.StartsWith((Join-Path $root '.codex')+'\',[StringComparison]::OrdinalIgnoreCase) -or (Test-Path $work)){throw 'Fresh project-local build directory required'}
New-Item -ItemType Directory $work|Out-Null
$payload=Join-Path $work 'payload';Expand-Archive -LiteralPath $Bundle -DestinationPath $payload
& python -B (Join-Path $PSScriptRoot 'payload.py') $payload (Join-Path $work 'Payload.wxs')
if($LASTEXITCODE){throw 'Server MSI file authoring failed'}
$out=Join-Path $work 'Kermaria-VPN-Server-1.0.0-x64.msi'
& $WixExe build (Join-Path $PSScriptRoot 'Package.wxs') (Join-Path $work 'Payload.wxs') -arch x64 -ext WixToolset.UI.wixext -culture fr-FR -d "PayloadDir=$payload" -o $out
if($LASTEXITCODE){throw 'Server MSI compilation failed'}
$signature=Set-AuthenticodeSignature -LiteralPath $out -Certificate $cert -HashAlgorithm SHA256
if($signature.Status -ne 'Valid'){throw 'Server MSI signing failed'}
[ordered]@{file=$out;sha256=(Get-FileHash $out).Hash;payloadSourceCommit=$ExpectedPayloadCommit;packagingSourceCommit=(& git -C $root rev-parse HEAD).Trim();bundleSha256=$ExpectedBundleSha256;installationMode='EMPTY';receiptRequired=$false;domainRequired=$false;serviceStarts='ManualStopped';nativeTestsPerformed=$false}|ConvertTo-Json|Set-Content (Join-Path $work 'provenance.json')
$out
