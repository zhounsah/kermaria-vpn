#requires -Version 7.2
$ErrorActionPreference='Stop'
$root=(Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../..')).Path
. (Join-Path $root 'shared/packaging/SourceState.ps1')
function Reject([scriptblock]$action,[string]$expected) {
 try { & $action | Out-Null } catch { if($_.Exception.Message -like "*$expected*"){return}; throw }
 throw "Expected refusal: $expected"
}
$id='test-'+[guid]::NewGuid().ToString('N')
foreach($version in @('1.0.17','1.0.19')) {
 $other=if($version -ceq '1.0.17'){'1.0.19'}else{'1.0.17'}
 foreach($kind in @('build','release')) {
  $relative=if($kind -ceq 'build'){".codex/builds/ssl-vpn-lab/$version/$id"}else{"Releases/Client/$version/LAB_ONLY/$id"}
  $cross=if($kind -ceq 'build'){".codex/builds/ssl-vpn-lab/$other/$id"}else{"Releases/Client/$other/LAB_ONLY/$id"}
  $null=Assert-KermariaSslLabPath -RepositoryRoot $root -Path (Join-Path $root $relative) -Kind $kind -ProductVersion $version
  Reject { Assert-KermariaSslLabPath -RepositoryRoot $root -Path (Join-Path $root $cross) -Kind $kind -ProductVersion $version } 'outside its dedicated directory'
 }
}
$existing=Join-Path $root 'Releases/Client/1.0.17/LAB_ONLY/run-fde2f19596cb4bb88cf61af5045e1cce'
if(Test-Path -LiteralPath $existing){Reject { Assert-KermariaSslLabPath -RepositoryRoot $root -Path $existing -Kind release -ProductVersion '1.0.17' } 'must be new'}
# The historical no-version call is confined to the 1.0.17 root.
$null=Assert-KermariaSslLabPath -RepositoryRoot $root -Path (Join-Path $root "Releases/Client/1.0.17/LAB_ONLY/$id") -Kind release
Reject { Assert-KermariaSslLabPath -RepositoryRoot $root -Path (Join-Path $root "Releases/Client/1.0.19/LAB_ONLY/$id") -Kind release } 'outside its dedicated directory'
foreach($invalid in @('1.0.18','1.0.20','01.0.19','1.0.19.0','../1.0.19')) {
 try { Assert-KermariaSslLabPath -RepositoryRoot $root -Path (Join-Path $root ".codex/builds/ssl-vpn-lab/1.0.19/$id") -Kind build -ProductVersion $invalid | Out-Null; throw 'Unsupported version accepted' }
 catch { if($_.FullyQualifiedErrorId -notlike 'ParameterArgumentValidationError*'){throw} }
}
$builder=Join-Path $root 'windows/msi/production-client/Build-ProductionCandidate.ps1'
$tokens=$null; $errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($builder,[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'Builder syntax invalid'}
$helper=$ast.Find({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Assert-SslLabOptions'},$true)
if($null -eq $helper){throw 'Builder LAB guard missing'}
. ([scriptblock]::Create($helper.Extent.Text))
$arguments=@{LabOnly=$true;SkipTests=$false;DeploymentScope='ACTIVE_CANDIDATE_UPDATER_UNQUALIFIED';CertificatePath='Cert:\CurrentUser\My\77931DA59EA5084AA8538C084B816C2CBFEEA034'}
foreach($version in @('1.0.17','1.0.19')) { Assert-SslLabOptions @arguments -ProductVersion $version }
# The LAB-only check is inert for non-LAB; the ordinary main/source gates still apply.
Assert-SslLabOptions -LabOnly $false -SkipTests $true -ProductVersion '1.0.20' -DeploymentScope 'PREPRODUCTION_CANDIDATE' -CertificatePath 'fixture'
foreach($version in @('1.0.18','1.0.20','1.0.19.0')) { Reject { Assert-SslLabOptions @arguments -ProductVersion $version } 'requires version' }
$bad=$arguments.Clone(); $bad.SkipTests=$true
Reject { Assert-SslLabOptions @bad -ProductVersion '1.0.19' } 'all tests'
$bad=$arguments.Clone(); $bad.CertificatePath='Cert:\CurrentUser\My\'+('A'*40)
Reject { Assert-SslLabOptions @bad -ProductVersion '1.0.19' } 'owner-authorized certificate'
$bad=$arguments.Clone(); $bad.DeploymentScope='PREPRODUCTION_CANDIDATE'
Reject { Assert-SslLabOptions @bad -ProductVersion '1.0.19' } 'requires version'
# Exercise the real entry point only with arguments refused before any build work.
$fakeOut=Join-Path $root ".codex/builds/ssl-vpn-lab/1.0.19/$id-output"
$fakeArtifacts=Join-Path $root ".codex/builds/ssl-vpn-lab/1.0.19/$id-artifacts"
$entry=@{OutputDirectory=$fakeOut;ArtifactsDirectory=$fakeArtifacts;WixExe='unused';WintunDirectory='unused';
 WireGuardSdkDirectory='unused';SourceCommit=('0'*40);CertificatePath='Cert:\CurrentUser\My\77931DA59EA5084AA8538C084B816C2CBFEEA034';SignTool='unused'}
foreach($version in @('1.0.18','1.0.20')) { Reject { & $builder @entry -LabOnly -ProductVersion $version } 'requires version' }
Reject { & $builder @entry -LabOnly -ProductVersion '1.0.19' -SkipTests } 'all tests'
Reject { & $builder @entry -LabOnly -ProductVersion '1.0.19' -AllowDirtyCandidate } 'refuses dirty'
$badEntry=$entry.Clone(); $badEntry.CertificatePath='Cert:\CurrentUser\My\'+('A'*40)
Reject { & $builder @badEntry -LabOnly -ProductVersion '1.0.19' } 'owner-authorized certificate'
if((Test-Path -LiteralPath $fakeOut) -or (Test-Path -LiteralPath $fakeArtifacts)){throw 'Refused builder created outputs'}
Assert-KermariaSslLabBranch 'qualification/ssl-vpn-final'
foreach($branch in @('main','qualification/ssl-vpn-final-other','qualification/SSL-vpn-final')) {
 Reject { Assert-KermariaSslLabBranch $branch } 'requires qualification/ssl-vpn-final'
}
$head=(& git -C $root rev-parse HEAD).Trim()
if($LASTEXITCODE -ne 0){throw 'Cannot determine fixture HEAD'}
Reject { Get-KermariaSourceState -RepositoryRoot $root -ExpectedCommit $head -SourcePaths @('Directory.Build.props') } 'official main branch'
Reject { Get-KermariaSslLabSourceState -RepositoryRoot $root -ExpectedCommit ('0'*40) -SourcePaths @('Directory.Build.props') } 'SourceCommit mismatch'
$dirty=@(& git -C $root status --porcelain=v1 --untracked-files=all -- 'shared/packaging/SourceState.ps1')
if($LASTEXITCODE -ne 0){throw 'Cannot inspect fixture input state'}
if($dirty.Count){Reject { Get-KermariaSslLabSourceState -RepositoryRoot $root -ExpectedCommit $head -SourcePaths @('shared/packaging/SourceState.ps1') } 'clean product inputs'}
$launcher=Join-Path $root 'lab/ssl-vpn-p0/Build-LabClient.ps1'
$versionParameter=(Get-Command -Name $launcher).Parameters['ProductVersion']
$set=@($versionParameter.Attributes | Where-Object { $_ -is [Management.Automation.ValidateSetAttribute] })
if($set.Count -ne 1 -or (($set[0].ValidValues | Sort-Object) -join ',') -cne '1.0.17,1.0.19'){throw 'Launcher version allowlist invalid'}
& python -B (Join-Path $root 'lab/ssl-vpn-p0/Test-LabClientMsi.py') --self-test
if($LASTEXITCODE -ne 0){throw 'SSL LAB host condition fixture failed'}
Write-Output 'PASS LAB version allowlist, isolated version paths, refusal guards and clone-only MSI fixture (no build)'
