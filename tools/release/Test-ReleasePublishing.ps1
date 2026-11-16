#requires -Version 7.2
param([Parameter(Mandatory)][string]$ReleaseDirectory,
 [Parameter(Mandatory)][string]$ExpectedSignerCertificateSha256,
 [Parameter(Mandatory)][string]$SourceRoot,
 [Parameter(Mandatory)][string]$FreshTestRoot)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'ReleaseCommon.ps1')
$source=Assert-KvpLocalPath ([IO.Path]::GetFullPath($SourceRoot));$release=Assert-KvpLocalPath ([IO.Path]::GetFullPath($ReleaseDirectory));$test=Assert-KvpLocalPath ([IO.Path]::GetFullPath($FreshTestRoot))
if(-not $test.StartsWith($source+'\',[StringComparison]::OrdinalIgnoreCase) -or (Test-Path -LiteralPath $test)){throw 'Fresh project-local test root required'}
$positive=& (Join-Path $PSScriptRoot 'Verify-Release.ps1') -Directory $release -ExpectedSignerCertificateSha256 $ExpectedSignerCertificateSha256 -SourceRoot $source
$refused=$false;try{& (Join-Path $PSScriptRoot 'Verify-Release.ps1') -Directory $release -ExpectedSignerCertificateSha256 $ExpectedSignerCertificateSha256 -RequireProduction|Out-Null}catch{if($_.Exception.Message -like 'PRODUCTION_NO_GO:*'){$refused=$true}else{throw}}
if(-not $refused){throw 'Unqualified production release was accepted'}
$wrongPin=$false;try{& (Join-Path $PSScriptRoot 'Verify-Release.ps1') -Directory $release -ExpectedSignerCertificateSha256 ('0'*64)|Out-Null}catch{if($_.Exception.Message -eq 'Code signer pin mismatch'){$wrongPin=$true}else{throw}}
if(-not $wrongPin){throw 'Wrong manifest signer accepted'}
$manifest=Read-KvpJson ([IO.File]::ReadAllBytes((Join-Path $release 'release-manifest.json')))
if($manifest.files[0].path -cne 'INSTALLATION.md'){throw 'Tampering test requires installation notes as first signed entry'}
New-Item -ItemType Directory -Path $test|Out-Null
foreach($name in 'release-manifest.json','release-manifest.p7s','INSTALLATION.md'){Copy-Item -LiteralPath (Join-Path $release $name) -Destination (Join-Path $test $name)}
[IO.File]::AppendAllText((Join-Path $test 'INSTALLATION.md'),"`nqualification tampering fixture`n")
$tamper=$false;try{& (Join-Path $PSScriptRoot 'Verify-Release.ps1') -Directory $test -ExpectedSignerCertificateSha256 $ExpectedSignerCertificateSha256|Out-Null}catch{if($_.Exception.Message -eq 'Release file digest mismatch'){$tamper=$true}else{throw}}
if(-not $tamper){throw 'Changed signed installation instructions accepted'}
[pscustomobject]@{positive=$positive;productionRefused=$refused;wrongSignerRefused=$wrongPin;changedSignedInstructionsRefused=$tamper;testFilesPreserved=$true;releaseModified=$false}
