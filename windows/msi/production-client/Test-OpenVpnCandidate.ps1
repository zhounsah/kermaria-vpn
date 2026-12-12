$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'OpenVpnCandidate.ps1')
$root=(Resolve-Path (Join-Path $PSScriptRoot '../../..')).Path
$checks=0
function Check([bool]$Value,[string]$Message){$script:checks++;if(-not $Value){throw "Échec fixture : $Message"}}
function MustFail([scriptblock]$Action,[string]$Message){$failed=$false;try{& $Action|Out-Null}catch{$failed=$true};Check $failed $Message}

foreach($candidate in @($false,$true)){
 foreach($ssl in @($false,$true)){foreach($skip in @($false,$true)){foreach($reboot in @($false,$true)){foreach($dirty in @($false,$true)){
  foreach($scope in @('ACTIVE_CANDIDATE_UPDATER_UNQUALIFIED','PREPRODUCTION_CANDIDATE')){
   $valid=(-not $candidate) -or (-not $ssl -and -not $skip -and -not $reboot -and -not $dirty -and $scope -ceq 'ACTIVE_CANDIDATE_UPDATER_UNQUALIFIED')
   $ok=$true;try{Assert-OpenVpnPackagingMode -Candidate $candidate -LabOnly $ssl -SkipTests $skip -Reboot $reboot -Dirty $dirty -Scope $scope}catch{$ok=$false}
   Check ($ok -eq $valid) 'combinaisons du candidat'
  }
 }}}}
}

# Exercise the exact inventory function from the builder, without running it.
$builder=Join-Path $PSScriptRoot 'Build-ProductionCandidate.ps1'
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($builder,[ref]$tokens,[ref]$errors)
Check ($errors.Count -eq 0) 'parse du constructeur'
$inventoryAst=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-SourceInventory'},$true)
Check ($null -ne $inventoryAst) 'fonction inventaire présente'
. ([scriptblock]::Create($inventoryAst.Extent.Text))
$sourcePaths=@('crates/kvp-openvpn','windows/msi/production-client')
$paths=@(Get-SourceInventory|ForEach-Object{$_.path})
Check ($paths -ccontains 'crates/kvp-openvpn/src/bin/windows_community_client.rs') 'worker Rust inclus dans les sources'
Check ($paths -ccontains 'crates/kvp-openvpn/Cargo.lock') 'Cargo.lock inclus dans les sources'
Check ($paths -ccontains 'windows/msi/production-client/OpenVpnCandidate.ps1') 'helper inclus dans les sources'
$buildText=[IO.File]::ReadAllText($builder)
Check ($buildText.Contains("'shared/packaging/Test-OpenVpnMsiExtraction.py'")) 'contrôleur partagé dans les sources'
Check ($buildText.Contains('-AllowDetachedMainCommit:$OpenVpnCommunityCandidate')) 'checkout détaché strictement conditionné'
Check ($buildText.Contains('-p:KermariaOpenVpnCommunityCandidate=false') -and $buildText.Contains('-p:KermariaOpenVpnCommunityCandidate=true')) 'propriété MSBuild explicite'
$sourceStateAst=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-BuildSourceState'},$true)
. ([scriptblock]::Create($sourceStateAst.Extent.Text))
$script:fixtureDirty=$false;$script:detachedAllowed=$false
function Get-KermariaSourceState {
 param([string]$RepositoryRoot,[string]$ExpectedCommit,[string[]]$SourcePaths,[switch]$AllowDetachedMainCommit)
 $script:detachedAllowed=$AllowDetachedMainCommit.IsPresent
 [pscustomobject]@{worktreeDirty=$script:fixtureDirty}
}
$SourceCommit='a'*40;$LabOnly=$false;$OpenVpnCommunityCandidate=$true
Get-BuildSourceState|Out-Null
Check $script:detachedAllowed 'checkout détaché strict autorisé en Community'
$script:fixtureDirty=$true
MustFail {Get-BuildSourceState} 'worktree Community sale refusé'
$OpenVpnCommunityCandidate=$false
Get-BuildSourceState|Out-Null
Check (-not $script:detachedAllowed) 'checkout détaché non autorisé en standard'
$uiAst=$ast.Find({param($n) $n -is [Management.Automation.Language.AssignmentStatementAst] -and $n.Left -is [Management.Automation.Language.VariableExpressionAst] -and $n.Left.VariablePath.UserPath -ceq 'uiExtension'},$true)
$OpenVpnCommunityCandidate=$true;. ([scriptblock]::Create($uiAst.Extent.Text))
Check ($uiExtension -ceq 'WixToolset.UI.wixext/5.0.2') 'extension UI Community épinglée'
$OpenVpnCommunityCandidate=$false;. ([scriptblock]::Create($uiAst.Extent.Text))
Check ($uiExtension -ceq 'WixToolset.UI.wixext') 'extension UI standard et SSL inchangée'
foreach($part in @('LAB_OPENVPN_ONLY_NOT_PUBLISHED',"`$buildManifest['openvpn_community_candidate']=`$true","`$buildManifest['openvpn_worker']=`$openVpnBuild",'Kermaria-VPN-Client-$ProductVersion-x64-LAB-OPENVPN.msi','lab_only=([bool]$LabOnly -or [bool]$OpenVpnCommunityCandidate)','source_commit=(& git -C $root rev-parse HEAD)','product_version=$ProductVersion','msi_sha256=(Get-FileHash $msi -Algorithm SHA256).Hash','files=$files')){Check ($buildText.Contains($part)) "manifeste $part"}
$versionCheck=$buildText.IndexOf('foreach($path in $owned){if([version]')
$appendWorker=$buildText.IndexOf("`$owned += (Join-Path `$payload 'service/kvp-openvpn-client-worker.exe')")
$signWorker=$buildText.IndexOf('& $sign -CertificatePath $CertificatePath -ArtifactPath $owned')
Check ($versionCheck -ge 0 -and $appendWorker -gt $versionCheck -and $signWorker -gt $appendWorker) 'signature worker après FileVersion .NET'
$manifestWrite=$buildText.IndexOf("Set-Content (Join-Path `$output 'manifest.json')")
$callback=$buildText.IndexOf('Invoke-OpenVpnMsiExtraction -WixExe')
Check ($manifestWrite -gt $signWorker -and $callback -gt $manifestWrite) 'extraction après signature et manifeste'

# Mock the decompiler and the not-yet-integrated shared verifier. No MSI exists.
$fixture=Join-Path $root ('.codex/openvpn-client-extraction-fixture-'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $fixture|Out-Null
[IO.File]::WriteAllText((Join-Path $fixture 'manifest.json'),'{}')
$script:wixArgs=@();$script:pythonArgs=@();$script:fixtureFailure='none'
function Invoke-FixtureWix { $script:wixArgs=@($args);$global:LASTEXITCODE=if($script:fixtureFailure -eq 'wix'){1}else{0} }
function python {
 $script:pythonArgs=@($args)
 $global:LASTEXITCODE=if($script:fixtureFailure -eq 'verifier'){1}else{0}
 if($script:fixtureFailure -eq 'none'){[IO.File]::WriteAllText((Join-Path $fixture 'extraction-verification.json'),'{}')}
}
$sha='a'*40
Invoke-OpenVpnMsiExtraction -WixExe 'Invoke-FixtureWix' -Msi 'fixture-msi' -Output $fixture -ProductVersion '1.0.75' -SourceCommit $sha -Root $root
Check ($script:wixArgs.Count -eq 7 -and $script:wixArgs[0] -ceq 'msi' -and $script:wixArgs[1] -ceq 'decompile' -and $script:wixArgs[3] -ceq '-o' -and $script:wixArgs[4] -ceq (Join-Path $fixture 'msi-inspection.wxs') -and $script:wixArgs[5] -ceq '-x' -and $script:wixArgs[6] -ceq (Join-Path $fixture 'msi-inspection')) 'appel décompilation'
Check ($script:pythonArgs.Count -eq 6 -and $script:pythonArgs[0] -ceq '-B' -and $script:pythonArgs[1] -ceq (Join-Path $root 'shared/packaging/Test-OpenVpnMsiExtraction.py') -and $script:pythonArgs[2] -ceq 'client' -and $script:pythonArgs[3] -ceq $fixture -and $script:pythonArgs[4] -ceq '1.0.75' -and $script:pythonArgs[5] -ceq $sha) 'appel vérificateur partagé'
$script:fixtureFailure='wix';$script:pythonArgs=@()
MustFail {Invoke-OpenVpnMsiExtraction -WixExe 'Invoke-FixtureWix' -Msi 'fixture-msi' -Output $fixture -ProductVersion '1.0.75' -SourceCommit $sha -Root $root} 'échec décompilation refusé'
Check ($script:pythonArgs.Count -eq 0) 'vérificateur non appelé après échec décompilation'
$script:fixtureFailure='verifier'
MustFail {Invoke-OpenVpnMsiExtraction -WixExe 'Invoke-FixtureWix' -Msi 'fixture-msi' -Output $fixture -ProductVersion '1.0.75' -SourceCommit $sha -Root $root} 'échec contrôleur refusé'
$missing=Join-Path $root ('.codex/openvpn-client-missing-proof-fixture-'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $missing|Out-Null
$script:fixtureFailure='missing'
MustFail {Invoke-OpenVpnMsiExtraction -WixExe 'Invoke-FixtureWix' -Msi 'fixture-msi' -Output $missing -ProductVersion '1.0.75' -SourceCommit $sha -Root $root} 'preuve absente refusée'
Write-Output "PASS: $checks contrôles sur fixtures ; aucune signature ni création MSI."
