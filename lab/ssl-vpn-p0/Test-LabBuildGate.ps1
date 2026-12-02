#requires -Version 7.2
param([Parameter(Mandatory)][string]$ScratchRoot)
$ErrorActionPreference='Stop'
$root=(Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../..')).Path
. (Join-Path $root 'shared/packaging/SourceState.ps1')
$head=(& git -C $root rev-parse HEAD).Trim()
function Reject([scriptblock]$action,[string]$expected){
 try { & $action | Out-Null } catch { if($_.Exception.Message -like "*$expected*"){return}; throw }
 throw "Expected refusal: $expected"
}
Assert-KermariaSslLabBranch 'qualification/ssl-vpn-final'
foreach($branch in @('main','qualification/ssl-vpn-final-other','qualification/SSL-vpn-final','other')){Reject { Assert-KermariaSslLabBranch $branch } 'requires qualification/ssl-vpn-final'}
Reject { Get-KermariaSourceState -RepositoryRoot $root -ExpectedCommit $head -SourcePaths @('Directory.Build.props') } 'official main branch'
$clean=Get-KermariaSslLabSourceState -RepositoryRoot $root -ExpectedCommit $head -SourcePaths @('Directory.Build.props')
if($clean.scope -cne 'LAB_ONLY_NOT_PUBLISHED' -or $clean.branch -cne 'qualification/ssl-vpn-final' -or $clean.productSourceClean -ne $true){throw 'SSL LAB clean source test failed.'}
$dirty=@(& git -C $root status --porcelain=v1 --untracked-files=all -- 'shared/packaging/SourceState.ps1' 'windows/msi/production-client')
if($dirty.Count){Reject { Get-KermariaSslLabSourceState -RepositoryRoot $root -ExpectedCommit $head -SourcePaths @('shared/packaging/SourceState.ps1','windows/msi/production-client') } 'clean product inputs'}
Reject { Get-KermariaSslLabSourceState -RepositoryRoot $root -ExpectedCommit ('0'*40) -SourcePaths @('Directory.Build.props') } 'SourceCommit mismatch'
$suffix='test-'+[guid]::NewGuid().ToString('N')
$lab=Join-Path $root (".codex/builds/ssl-vpn-lab/"+$suffix)
$null=Assert-KermariaSslLabPath -RepositoryRoot $root -Path $lab -Kind build
$null=Assert-KermariaSslLabPath -RepositoryRoot $root -Path (Join-Path $root ("Releases/Client/1.0.17/LAB_ONLY/"+$suffix)) -Kind release
Reject { Assert-KermariaSslLabPath -RepositoryRoot $root -Path (Join-Path $root ("Releases/Client/1.0.17/Recette-interne/"+$suffix)) -Kind release } 'outside its dedicated directory'
Reject { Assert-KermariaSslLabPath -RepositoryRoot $root -Path (Join-Path $root (".codex/builds/commercial/"+$suffix)) -Kind build } 'outside its dedicated directory'
$scratch=[IO.Path]::GetFullPath($ScratchRoot)
$guarded=Assert-KermariaSslLabPath -RepositoryRoot $root -Path $scratch -Kind build
New-Item -ItemType Directory -Path $guarded -Force | Out-Null
$labMsiTest=Join-Path $root 'lab/ssl-vpn-p0/Test-LabClientMsi.py'
& python -B $labMsiTest --self-test
if($LASTEXITCODE -ne 0){throw 'SSL LAB host condition fixture failed.'}
$commercialWxs=Join-Path $root 'windows/msi/production-client/Package.wxs'
$beforeWxs=(Get-FileHash -LiteralPath $commercialWxs -Algorithm SHA256).Hash
$generatedWxs=Join-Path $guarded 'Package.SSL-LAB.fixture.wxs'
& python -B $labMsiTest --write-wxs $commercialWxs $generatedWxs
if($LASTEXITCODE -ne 0){throw 'SSL LAB WiX fixture generation failed.'}
& python -B $labMsiTest --check-wxs $generatedWxs
if($LASTEXITCODE -ne 0 -or (Get-FileHash -LiteralPath $commercialWxs -Algorithm SHA256).Hash -cne $beforeWxs){throw 'SSL LAB WiX fixture invalid or commercial source changed.'}
& python -B $labMsiTest --check-wxs $commercialWxs 2>$null
if($LASTEXITCODE -eq 0){throw 'Commercial WiX was incorrectly accepted as restricted LAB WiX.'}
$link=Join-Path $guarded 'redirected'
New-Item -ItemType Junction -Path $link -Target $guarded | Out-Null
Reject { Assert-KermariaSslLabPath -RepositoryRoot $root -Path (Join-Path $link 'output') -Kind build } 'Redirected SSL LAB output refused'
$ignored=Join-Path $guarded 'ignored-input.cs'
[IO.File]::WriteAllText($ignored,'// fixture ignored input')
$relative=[IO.Path]::GetRelativePath($root,$ignored).Replace('\','/')
Reject { Get-KermariaSslLabSourceState -RepositoryRoot $root -ExpectedCommit $head -SourcePaths @($relative) } 'Untracked or ignored SSL LAB product input refused'
$builder=Join-Path $root 'windows/msi/production-client/Build-ProductionCandidate.ps1'
$output=Join-Path $guarded 'unused-output'; $artifacts=Join-Path $guarded 'unused-artifacts'
$argsForBuild=@{ OutputDirectory=$output; ArtifactsDirectory=$artifacts; WixExe='unused'; WintunDirectory=$guarded;
 WireGuardSdkDirectory=$guarded; SourceCommit=$head; CertificatePath='Cert:\CurrentUser\My\77931DA59EA5084AA8538C084B816C2CBFEEA034'; ProductVersion='1.0.17'; SignTool='unused' }
Reject { & $builder @argsForBuild } 'official main branch'
Reject { & $builder @argsForBuild -LabOnly -SkipTests } 'all tests'
Reject { & $builder @argsForBuild -LabOnly -AllowDirtyCandidate } 'refuses dirty'
if($dirty.Count){Reject { & $builder @argsForBuild -LabOnly } 'clean product inputs'}
if((Test-Path -LiteralPath $output) -or (Test-Path -LiteralPath $artifacts)){throw 'Refused builder created outputs.'}
Write-Output 'PASS SSL LAB branch, release main-only guard, dirty and ignored sources, isolated output paths'
