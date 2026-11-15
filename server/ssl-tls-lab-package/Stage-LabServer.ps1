param(
 [Parameter(Mandatory)][string]$ZipPath,[Parameter(Mandatory)][string]$ExpectedZipSha256,
 [Parameter(Mandatory)][string]$ExpectedManifestSha256,[Parameter(Mandatory)][string]$ExpectedCommit,
 [Parameter(Mandatory)][string]$Version,[Parameter(Mandatory)][string]$PackageRoot,
 [Parameter(Mandatory)][string]$InstallRoot,[Parameter(Mandatory)][string]$DataRoot,
 [Parameter(Mandatory)][string]$TransactionRoot,[switch]$RegisterServices
)
$ErrorActionPreference='Stop'
$module=Join-Path $PSScriptRoot 'LabPayloadTransaction.ps1'
if(-not (Test-Path -LiteralPath $module)){$module=Join-Path $PSScriptRoot '../../shared/packaging/LabPayloadTransaction.ps1'}
. $module
. (Join-Path $PSScriptRoot 'LabServices.ps1')
if($RegisterServices){Assert-LabServerMachine}
foreach($plan in Get-LabServerServicePlan $InstallRoot $DataRoot){
 $current=Get-Service -Name $plan.name -ErrorAction SilentlyContinue
 if($current -and $current.Status -ne 'Stopped'){throw 'Stop the owned LAB services before a file transaction.'}
}
$p=Assert-LabPath $PackageRoot
foreach($root in @($InstallRoot,$DataRoot,$TransactionRoot)){if(Test-LabOverlap $p (Assert-LabPath $root)){throw 'Extraction and installation/data/transaction roots overlap.'}}
if(Test-Path -LiteralPath $p){throw 'Fresh extraction directory required.'}
& (Join-Path $PSScriptRoot 'Verify-Bundle.ps1') -ZipPath $ZipPath -ExpectedZipSha256 $ExpectedZipSha256 -ExpectedManifestSha256 $ExpectedManifestSha256 -SignatureCheckDirectory ($p+'-signature-check') -ExpectedCommit $ExpectedCommit -ExpectedSchema kermaria-server-cng-lab-bundle-v1 -ExpectedVersion $Version | Out-Null
Add-Type -AssemblyName System.IO.Compression.FileSystem
[IO.Compression.ZipFile]::ExtractToDirectory([IO.Path]::GetFullPath($ZipPath),$p)
$manifest=Get-Content -LiteralPath (Join-Path $p 'manifest.json') -Raw|ConvertFrom-Json
$entries=@($manifest.files|ForEach-Object {[pscustomobject]@{path=$_.path;sha256=$_.sha256}})
$entries += [pscustomobject]@{path='manifest.json';sha256=$ExpectedManifestSha256}
$transaction=Invoke-LabPayloadDeploy -ManifestFiles $entries -PackageRoot $p -InstallRoot $InstallRoot -DataRoot $DataRoot -TransactionRoot $TransactionRoot -Scope LAB_ONLY_NO_RUNTIME
if($RegisterServices){Register-LabServerServices -InstallRoot $InstallRoot -DataRoot $DataRoot}
[ordered]@{transaction=$transaction;version=$Version;dataRootTouched=$false;servicesStarted=$false;scmRegistrationRequested=[bool]$RegisterServices}|ConvertTo-Json
