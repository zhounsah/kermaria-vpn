param([Parameter(Mandatory)][string]$WorkRoot,[Parameter(Mandatory)][string]$OldZip,[Parameter(Mandatory)][string]$NewZip,[Parameter(Mandatory)][string]$NewZipSha256,[Parameter(Mandatory)][string]$NewManifestSha256,[Parameter(Mandatory)][string]$ExpectedCommit,[Parameter(Mandatory)][string]$EvidencePath)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '../../shared/packaging/LabPayloadTransaction.ps1')
if(Test-Path -LiteralPath $WorkRoot){throw 'Fresh fixture workspace required.'}
$w=Assert-LabPath $WorkRoot;New-Item -ItemType Directory -Path $w|Out-Null
$install=Join-Path $w 'current';$data=Join-Path $w 'external-data';$transactions=Join-Path $w 'transactions'
New-Item -ItemType Directory -Path $data|Out-Null
foreach($name in @('identity.opaque','journal.placeholder','profile.opaque')){[IO.File]::WriteAllText((Join-Path $data $name),'SYNTHETIC LAB_ONLY_NO_RUNTIME NON_AUTHORIZATION')}
function Snapshot([string]$root){@((Get-ChildItem -LiteralPath $root -File -Recurse|Sort-Object FullName)|ForEach-Object {[IO.Path]::GetRelativePath($root,$_.FullName)+':'+(Get-FileHash -LiteralPath $_.FullName).Hash}) -join "`n"}
$before=Snapshot $data
function Stage([string]$zip,[string]$package,[string]$version,[string]$archiveHash,[string]$manifestHash,[string]$commit){
 & (Join-Path $PSScriptRoot 'Stage-LabServer.ps1') -ZipPath $zip -ExpectedZipSha256 $archiveHash -ExpectedManifestSha256 $manifestHash -ExpectedCommit $commit -Version $version -PackageRoot $package -InstallRoot $install -DataRoot $data -TransactionRoot $transactions | ConvertFrom-Json
}
$baseline=Stage $OldZip (Join-Path $w 'package-090') '0.9.0' '8CBB93C3E50281F9F712919E454AB6F5D3EA353F0103C72A8713262088D2B3C5' '2682505BA05829B0400151BB297540029E1482E4D13E4080CB18143C01CB0AA3' 'b53e92c181173d0c02b1c73bdb76be9ea961a5c5'
$old=Snapshot $install
$upgrade=Stage $NewZip (Join-Path $w 'package-091') '0.9.1' $NewZipSha256 $NewManifestSha256 $ExpectedCommit
$upgraded=Snapshot $install
if($old -ceq $upgraded){throw 'Upgrade did not replace real payload.'}
$m=Get-Content -LiteralPath (Join-Path $w 'package-091/manifest.json') -Raw|ConvertFrom-Json
$entries=@($m.files|ForEach-Object {[pscustomobject]@{path=$_.path;sha256=$_.sha256}})+@([pscustomobject]@{path='manifest.json';sha256=$NewManifestSha256})
$repair=Invoke-LabPayloadDeploy -ManifestFiles $entries -PackageRoot (Join-Path $w 'package-091') -InstallRoot $install -DataRoot $data -TransactionRoot $transactions -Scope LAB_ONLY_NO_RUNTIME
if((Snapshot $install) -cne $upgraded){throw 'Repair changed edition bytes.'}
Invoke-LabPayloadRollback -InstallRoot $install -DataRoot $data -TransactionRoot $transactions -TransactionId (Split-Path $repair -Leaf) -Scope LAB_ONLY_NO_RUNTIME|Out-Null
Invoke-LabPayloadRollback -InstallRoot $install -DataRoot $data -TransactionRoot $transactions -TransactionId (Split-Path $upgrade.transaction -Leaf) -Scope LAB_ONLY_NO_RUNTIME|Out-Null
if((Snapshot $install) -cne $old){throw 'Rollback did not restore baseline bytes.'}
$retired=Invoke-LabPayloadRetire -InstallRoot $install -DataRoot $data -TransactionRoot $transactions -Scope LAB_ONLY_NO_RUNTIME
if((Test-Path -LiteralPath $install) -or (Snapshot $data) -cne $before){throw 'Retirement or data preservation failed.'}
[ordered]@{scope='REAL_SIGNED_PAYLOAD_FILE_TRANSACTIONS_ONLY';baseline='0.9.0';candidate='0.9.1';upgrade=$true;repair=$true;rollbackExact=$true;retirement=$true;externalDataUnchanged=$true;servicesRegistered=$false;servicesStarted=$false;nativeInstallerQualified=$false;policyCreated=$false;retired=$retired}|ConvertTo-Json|Set-Content -LiteralPath $EvidencePath -Encoding utf8
'PASS real signed server payload upgrade/repair/rollback/retire, external data unchanged; no native services'
