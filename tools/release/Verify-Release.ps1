#requires -Version 7.2
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Directory,
      [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$ExpectedSignerCertificateSha256,
      [string]$SourceRoot,[switch]$RequireProduction)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'ReleaseCommon.ps1')
$root=Assert-KvpLocalPath ([IO.Path]::GetFullPath($Directory))
$manifest=Get-KvpCmsManifest ([IO.File]::ReadAllBytes((Join-Path $root 'release-manifest.json'))) ([IO.File]::ReadAllBytes((Join-Path $root 'release-manifest.p7s'))) $ExpectedSignerCertificateSha256
if($manifest.schema -cne 'kermaria-canonical-release-v1' -or $manifest.productName -cne 'Kermaria VPN' -or $manifest.version -notmatch '^\d+\.\d+\.\d+$' -or $manifest.sourceCommit -notmatch '^[0-9a-f]{40}$' -or $manifest.shippingState -cne 'PRODUCTION_NO_GO'){throw 'Release identity or qualification contract mismatch'}
$expected=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach($file in $manifest.files){if($file.path.Contains('/') -or -not $expected.Add($file.path)){throw 'Release must contain unique flat files'};$path=Get-KvpChild $root $file.path;$item=Get-Item -LiteralPath $path;if($item.Length -ne $file.bytes -or (Get-KvpSha $path) -ine $file.sha256){throw 'Release file digest mismatch'}}
foreach($name in 'release-manifest.json','release-manifest.p7s'){if(-not $expected.Add($name)){throw 'Reserved manifest file listed'}}
$actual=@(Get-ChildItem -LiteralPath $root -Force)
if($actual.Count -ne $expected.Count -or @($actual|Where-Object{$_.PSIsContainer -or -not $expected.Contains($_.Name)}).Count){throw 'Unlisted release file or directory'}
$client="Kermaria-VPN-Client-$($manifest.version)-x64.msi";$server="Kermaria-VPN-Server-$($manifest.version)-x64.zip"
foreach($name in $client,$server,'INSTALLATION.md','QUALIFICATION.md','SHA256SUMS.txt','Verify-Release.ps1','ReleaseCommon.ps1'){if(-not $expected.Contains($name)){throw 'Required release content absent'}}
$sums=[IO.File]::ReadAllLines((Join-Path $root 'SHA256SUMS.txt'))
if($sums.Count -ne 2){throw 'Package checksum list mismatch'}
foreach($name in $client,$server){if($sums -cnotcontains ((Get-KvpSha (Join-Path $root $name))+'  '+$name)){throw 'Package SHA256SUMS mismatch'}}
Assert-KvpMsi (Join-Path $root $client) $manifest.version $ExpectedSignerCertificateSha256
$serverManifest=Get-KvpServerManifest (Join-Path $root $server) $ExpectedSignerCertificateSha256
if($serverManifest.sourceCommit -cne $manifest.sourceCommit -or $serverManifest.version -cne $manifest.version -or $serverManifest.deployment -cne 'NO_GO'){throw 'Server source pair mismatch'}
if($SourceRoot){$source=Assert-KvpLocalPath ([IO.Path]::GetFullPath($SourceRoot));Assert-KvpFingerprints $source $manifest.sourceFingerprints.client;Assert-KvpFingerprints $source $manifest.sourceFingerprints.server}
if($RequireProduction){throw 'PRODUCTION_NO_GO: native Windows 11 MSI lifecycle, maintenance, public publisher and production admission/deployment gates remain unqualified'}
[pscustomobject]@{status=$(if($SourceRoot){'SOURCE_PASS'}else{'INTEGRITY_PASS'});shippingState=$manifest.shippingState;sourceCommit=$manifest.sourceCommit;version=$manifest.version;verifiedFiles=$actual.Count;msiAuthenticode='Valid';serverCms='Valid';releaseCms='Valid';onlineRevocationRequired=$true;sourceFingerprintsVerified=[bool]$SourceRoot}
