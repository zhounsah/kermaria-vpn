#requires -Version 7.2
param([Parameter(Mandatory)][string]$ScratchRoot,[string]$RejectedSignedFixture)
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
# The two supported versions must never share build or release roots.
foreach($version in @('1.0.17','1.0.19')){
 $other=if($version -ceq '1.0.17'){'1.0.19'}else{'1.0.17'}
 foreach($kind in @('build','release')){
  $relative=if($kind -ceq 'build'){".codex/builds/ssl-vpn-lab/$version/$suffix"}else{"Releases/Client/$version/LAB_ONLY/$suffix"}
  $cross=if($kind -ceq 'build'){".codex/builds/ssl-vpn-lab/$other/$suffix"}else{"Releases/Client/$other/LAB_ONLY/$suffix"}
  $null=Assert-KermariaSslLabPath -RepositoryRoot $root -Path (Join-Path $root $relative) -Kind $kind -ProductVersion $version
  Reject { Assert-KermariaSslLabPath -RepositoryRoot $root -Path (Join-Path $root $cross) -Kind $kind -ProductVersion $version } 'outside its dedicated directory'
 }
}
foreach($invalid in @('1.0.18','1.0.20','01.0.19','1.0.19.0','../1.0.19')){
 try { Assert-KermariaSslLabPath -RepositoryRoot $root -Path (Join-Path $root ".codex/builds/ssl-vpn-lab/1.0.19/$suffix") -Kind build -ProductVersion $invalid | Out-Null; throw 'Unsupported version accepted' }
 catch { if($_.FullyQualifiedErrorId -notlike 'ParameterArgumentValidationError*'){throw} }
}
$lab=Join-Path $root (".codex/builds/ssl-vpn-lab/1.0.17/"+$suffix)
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
$badArgs=$argsForBuild.Clone(); $badArgs.CertificatePath='Cert:\CurrentUser\Root\'+('A'*40)
Reject { & $builder @badArgs -LabOnly } 'owner-authorized certificate'
$launcher=Join-Path $root 'lab/ssl-vpn-p0/Build-LabClient.ps1'
$fingerprintParameter=(Get-Command -Name $launcher).Parameters['CertificateThumbprint']
if($null -eq $fingerprintParameter -or @($fingerprintParameter.Attributes | Where-Object { $_ -is [Management.Automation.ParameterAttribute] -and $_.Mandatory }).Count -ne 1){throw 'Explicit certificate thumbprint must be mandatory.'}
$launcherArgs=@{SourceCommit=$head;WixExe='unused';SignTool='unused';WintunDirectory=$guarded;WireGuardSdkDirectory=$guarded}
foreach($invalid in @('bad',('A'*39),('A'*41))){
 try { & $launcher @launcherArgs -CertificateThumbprint $invalid; throw 'Malformed thumbprint accepted' }
 catch { if($_.FullyQualifiedErrorId -notlike 'ParameterArgumentValidationError*'){throw} }
}
foreach($store in @('CurrentUser','LocalMachine')){
 try { & $launcher @launcherArgs -CertificateThumbprint ('A'*40) -CertificateStore $store; throw 'Missing certificate accepted' }
 catch { if($_.Exception.GetType().FullName -cne 'System.Management.Automation.ItemNotFoundException'){throw} }
}
$tokens=$null; $errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($builder,[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'Builder syntax invalid'}
$helper=$ast.Find({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Get-SslLabSignToolArguments'},$true)
if($null -eq $helper){throw 'Signer argument builder absent'}
. ([scriptblock]::Create($helper.Extent.Text))
$userArgs=@(Get-SslLabSignToolArguments -CertificatePath ('Cert:\CurrentUser\My\'+('A'*40)) -Thumbprint ('A'*40) -MsiPath 'fixture.msi')
$machineArgs=@(Get-SslLabSignToolArguments -CertificatePath ('Cert:\LocalMachine\My\'+('B'*40)) -Thumbprint ('B'*40) -MsiPath 'fixture.msi')
if($userArgs -contains '/sm' -or $machineArgs -notcontains '/sm' -or $userArgs -notcontains ('A'*40) -or $machineArgs -notcontains ('B'*40) -or
   $userArgs[-1] -cne 'fixture.msi' -or $machineArgs[-1] -cne 'fixture.msi'){throw 'Signtool certificate store selection incorrect.'}
if($RejectedSignedFixture){
 $fixture=Get-Item -LiteralPath $RejectedSignedFixture
 $sig=Get-AuthenticodeSignature -LiteralPath $fixture.FullName
 if($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Thumbprint -cne '77931DA59EA5084AA8538C084B816C2CBFEEA034'){throw 'Rejected signer fixture invalid.'}
 $audited=Join-Path $guarded 'previous-signer-payload'; New-Item -ItemType Directory -Path $audited | Out-Null
 Copy-Item -LiteralPath $fixture.FullName -Destination (Join-Path $audited $fixture.Name)
 $report=Join-Path $guarded 'previous-signer-audit.json'
 & python -B (Join-Path $root 'shared/packaging/audit_commercial_payload.py') $audited --report $report
 if($LASTEXITCODE -eq 0){throw 'Previously rejected signed artifact incorrectly passed neutrality audit.'}
 $audit=Get-Content -LiteralPath $report -Raw | ConvertFrom-Json
 if($audit.knownValueGate -cne 'FAIL' -or @($audit.findings|Where-Object {$_.rule -in @('personal_domain','personal_host')}).Count -eq 0){throw 'Expected signed-certificate neutrality findings missing.'}
 Write-Output 'PASS previously rejected signed fixture still fails the unchanged neutrality audit'
}
if((Test-Path -LiteralPath $output) -or (Test-Path -LiteralPath $artifacts)){throw 'Refused builder created outputs.'}
Write-Output 'PASS SSL LAB branch, release main-only guard, dirty and ignored sources, isolated output paths'
