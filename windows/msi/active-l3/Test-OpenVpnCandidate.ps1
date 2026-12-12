$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'OpenVpnCandidate.ps1')
$root = (Resolve-Path (Join-Path $PSScriptRoot '../../..')).Path
$scratch = Join-Path $root ('.codex/openvpn-packaging-fixtures-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $scratch | Out-Null
$checks = 0
function Check([bool]$Value, [string]$Message) { $script:checks++; if (-not $Value) { throw "Échec fixture : $Message" } }
function MustFail([scriptblock]$Action, [string]$Message) { $failed = $false; try { & $Action | Out-Null } catch { $failed = $true }; Check $failed $Message }

foreach ($candidate in @($false, $true)) {
 foreach ($lab in @($false, $true)) {
  foreach ($reboot in @($false, $true)) {
   foreach ($scope in @('ACTIVE_CANDIDATE_UPDATER_UNQUALIFIED','PREPRODUCTION_CANDIDATE')) {
    $valid = -not $candidate -or ($lab -and -not $reboot -and $scope -ceq 'ACTIVE_CANDIDATE_UPDATER_UNQUALIFIED')
    $ok = $true
    try { Assert-OpenVpnPackagingMode -Candidate $candidate -LabOnly $lab -Reboot $reboot -Scope $scope } catch { $ok = $false }
    Check ($ok -eq $valid) 'combinaisons LAB / reboot / scope'
   }
  }
 }
}

$script:symbol = $false
$script:msbuildCalls = @()
function dotnet {
 $script:msbuildCalls += ,@($args)
 $global:LASTEXITCODE = 0
 if ($script:symbol) { 'TRACE;EXISTING;KVP_OPENVPN_CANDIDATE;RELEASE' } else { 'TRACE;EXISTING;RELEASE' }
}
Test-OpenVpnCompilationMode -Root $root -Candidate:$false
Check ($script:msbuildCalls.Count -eq 3 -and @($script:msbuildCalls | Where-Object { $_ -contains '-p:KermariaOpenVpnCommunityCandidate=false' }).Count -eq 3) 'standard désactivé explicitement'
MustFail { Test-OpenVpnCompilationMode -Root $root -Candidate:$true } 'opt-in absent refusé'
$script:symbol = $true
$script:msbuildCalls = @()
Test-OpenVpnCompilationMode -Root $root -Candidate:$true
Check ($script:msbuildCalls.Count -eq 3 -and @($script:msbuildCalls | Where-Object { $_ -contains '-p:KermariaOpenVpnCommunityCandidate=true' }).Count -eq 3) 'opt-in propagé aux trois projets'
MustFail { Test-OpenVpnCompilationMode -Root $root -Candidate:$false } 'symbole ambiant refusé en standard'

$script:cargoOutcome = 'success'
$script:cargoArgs = @()
function rustc {
 $global:LASTEXITCODE = 0
 if ($args[0] -eq '-vV') { 'rustc 1.99.1'; 'host: x86_64-pc-windows-gnu' } else { 'rustc 1.99.1 (1234567 2026-01-01)' }
}
function cargo {
 $global:LASTEXITCODE = 0
 if ($args[0] -eq '--version') { 'cargo 1.99.1 (1234567 2026-01-01)'; return }
 $script:cargoArgs = @($args)
 $dir = $args[[array]::IndexOf($args, '--target-dir') + 1]
 if ($script:cargoOutcome -ne 'missing') {
  $file = Join-Path $dir 'x86_64-pc-windows-gnu/release/kvp-openvpn-client-worker.exe'
  New-Item -ItemType Directory -Path (Split-Path $file) -Force | Out-Null
  if ($script:cargoOutcome -eq 'empty') { [IO.File]::WriteAllBytes($file, [byte[]]@()) } else { [IO.File]::WriteAllText($file, 'fixture-worker') }
 }
 if ($script:cargoOutcome -eq 'failure') { $global:LASTEXITCODE = 1 }
}
function New-Fixture([string]$Name) {
 $path = Join-Path $scratch $Name
 New-Item -ItemType Directory -Path (Join-Path $path 'payload/service') -Force | Out-Null
 return $path
}
$previous = $env:CARGO_ENCODED_RUSTFLAGS
$env:CARGO_ENCODED_RUSTFLAGS = 'fixture-original-flag'
try {
 $fixture = New-Fixture 'success'
 $metadata = Build-OpenVpnCandidateWorker -Root $root -Output $fixture -Payload (Join-Path $fixture 'payload')
 foreach ($arg in @('--locked','--offline','--release','--target','x86_64-pc-windows-gnu','--features','community-worker','--bin','kvp-openvpn-client-worker')) { Check ($script:cargoArgs -contains $arg) "argument Cargo $arg" }
 Check ($metadata.locked -and $metadata.offline -and $metadata.target -ceq 'x86_64-pc-windows-gnu' -and $metadata.features.Count -eq 1 -and $metadata.features[0] -ceq 'community-worker') 'provenance worker'
 Check ((Get-FileHash (Join-Path $fixture 'payload/service/kvp-openvpn-client-worker.exe')).Hash -ceq $metadata.unsigned_sha256) 'copie du worker'
 Check ($env:CARGO_ENCODED_RUSTFLAGS -ceq 'fixture-original-flag') 'restauration des options Rust'
 MustFail { Build-OpenVpnCandidateWorker -Root $root -Output $fixture -Payload (Join-Path $fixture 'payload') } 'cible préexistante refusée'
 foreach ($outcome in @('failure','missing','empty')) {
  $script:cargoOutcome = $outcome
  $fixture = New-Fixture $outcome
  MustFail { Build-OpenVpnCandidateWorker -Root $root -Output $fixture -Payload (Join-Path $fixture 'payload') } "worker $outcome refusé"
  Check (-not (Test-Path (Join-Path $fixture 'payload/service/kvp-openvpn-client-worker.exe'))) "worker $outcome non copié"
 }
 $leak = Join-Path $scratch 'leak.exe'
 [IO.File]::WriteAllText($leak, "fixture $env:USERNAME fixture")
 MustFail { Assert-OpenVpnWorkerNeutral -Path $leak -Root $root } 'identifiant local refusé'
} finally { $env:CARGO_ENCODED_RUSTFLAGS = $previous }

# Exercise edition verification with arbitrary fixture bytes and a signature double.
# No MSI is built or executed and no Authenticode operation is performed.
$editionDir = New-Fixture 'edition'
$version = '1.2.3'
$commit = 'a' * 40
$signer = 'B' * 40
$worker = Join-Path $editionDir 'payload/service/kvp-openvpn-client-worker.exe'
[IO.File]::WriteAllText($worker, 'fixture-worker')
$packageName = "Kermaria-VPN-Client-$version-win-x64-LAB-OPENVPN.msi"
$package = Join-Path $editionDir $packageName
[IO.File]::WriteAllText($package, 'not an MSI')
$packageHash = (Get-FileHash $package).Hash
$fixtureBuild = [ordered]@{
 source_commit=$commit; source_worktree_dirty=$false; product_version=$version; msi_sha256=$packageHash; lab_only=$true
 openvpn_community_candidate=$true; distribution='NOT_PUBLISHED'
 source_files=@(@{path='Directory.Build.props'},@{path='crates/kvp-openvpn/Cargo.lock'},@{path='crates/kvp-openvpn/src/bin/windows_community_client.rs'})
 openvpn_worker=@{source='crates/kvp-openvpn';lock='crates/kvp-openvpn/Cargo.lock';target='x86_64-pc-windows-gnu';profile='release';features=@('community-worker');payload='service/kvp-openvpn-client-worker.exe';locked=$true;offline=$true;unsigned_sha256=('A'*64)}
 files=@(@{path='service/kvp-openvpn-client-worker.exe';sha256=(Get-FileHash $worker).Hash})
}
$buildFile = Join-Path $editionDir 'build-manifest.json'
$fixtureBuild | ConvertTo-Json -Depth 6 | Set-Content $buildFile -Encoding utf8
$edition = [ordered]@{schema='kermaria-lab-edition-v1';scope='LAB_ONLY_NOT_PUBLISHED';edition='client';version=$version;targetOS='windows-11-x64';sourceCommit=$commit;sourceDirty=$false;transportPrimary='tls_tcp';tlsMinimum='1.3';protocolAdmission='KVP3';nativeVpnQualified=$false;package=$packageName;packageSha256=$packageHash;buildManifest='build-manifest.json';buildManifestSha256=(Get-FileHash $buildFile).Hash;signerThumbprint=$signer;openVpnCommunityCandidate=$true;customNdisDriverIncluded=$false;profile='NotDistributed';prerequisites=@('fixture');nativeMsiLifecycleQualified=$false;publicationPerformed=$false}
$editionFile = Join-Path $editionDir 'edition-manifest.json'
$edition | ConvertTo-Json -Depth 6 | Set-Content $editionFile -Encoding utf8
$global:OpenVpnFixtureInvalidWorkerSignature = $false
$global:OpenVpnFixtureSigner = $signer
function Get-AuthenticodeSignature {
 param([string]$LiteralPath)
 $status = if ($global:OpenVpnFixtureInvalidWorkerSignature -and $LiteralPath -like '*kvp-openvpn-client-worker.exe') { 'NotSigned' } else { 'Valid' }
 [pscustomobject]@{Status=$status;SignerCertificate=[pscustomobject]@{Thumbprint=$global:OpenVpnFixtureSigner}}
}
$editionVerifier = Join-Path $PSScriptRoot 'Test-ClientEdition.ps1'
& $editionVerifier -Directory $editionDir -ExpectedVersion $version -ExpectedCommit $commit -OpenVpnCommunityCandidate | Out-Null
Check $true 'édition candidate fixture acceptée avec double de signature'
MustFail { & $editionVerifier -Directory $editionDir -ExpectedVersion $version -ExpectedCommit $commit } 'édition candidate refusée comme standard'
$global:OpenVpnFixtureInvalidWorkerSignature = $true
MustFail { & $editionVerifier -Directory $editionDir -ExpectedVersion $version -ExpectedCommit $commit -OpenVpnCommunityCandidate } 'signature worker invalide refusée'
$global:OpenVpnFixtureInvalidWorkerSignature = $false
[IO.File]::WriteAllText($worker, 'fixture-tampered')
MustFail { & $editionVerifier -Directory $editionDir -ExpectedVersion $version -ExpectedCommit $commit -OpenVpnCommunityCandidate } 'worker altéré refusé'

# Historical standard LAB editions have no OpenVPN fields and remain valid.
$standardDir = New-Fixture 'standard-edition'
$standardPackage = "Kermaria-VPN-Client-$version-win-x64-LAB_ONLY.msi"
[IO.File]::WriteAllText((Join-Path $standardDir $standardPackage), 'not an MSI')
$fixtureBuild.Remove('openvpn_community_candidate'); $fixtureBuild.Remove('distribution'); $fixtureBuild.Remove('openvpn_worker')
$fixtureBuild.msi_sha256 = (Get-FileHash (Join-Path $standardDir $standardPackage)).Hash
$fixtureBuild.files = @()
$standardBuildFile = Join-Path $standardDir 'build-manifest.json'
$fixtureBuild | ConvertTo-Json -Depth 6 | Set-Content $standardBuildFile -Encoding utf8
$edition.Remove('openVpnCommunityCandidate')
$edition.package = $standardPackage; $edition.packageSha256 = $fixtureBuild.msi_sha256; $edition.buildManifestSha256 = (Get-FileHash $standardBuildFile).Hash
$edition | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $standardDir 'edition-manifest.json') -Encoding utf8
& $editionVerifier -Directory $standardDir -ExpectedVersion $version -ExpectedCommit $commit | Out-Null
Check $true 'édition standard historique acceptée'
MustFail { & $editionVerifier -Directory $standardDir -ExpectedVersion $version -ExpectedCommit $commit -OpenVpnCommunityCandidate } 'édition standard refusée comme candidate'

# WiX harvesting sees the worker as an ordinary payload file; no MSI build.
$wixFixture = New-Fixture 'wix'
$wixPayload = Join-Path $wixFixture 'payload'
[IO.File]::WriteAllText((Join-Path $wixPayload 'Kermaria.L3Active.Client.exe'), 'fixture')
[IO.File]::WriteAllText((Join-Path $wixPayload 'service/kvp-openvpn-client-worker.exe'), 'fixture-worker')
$wxs = Join-Path $wixFixture 'payload.wxs'
& python -B (Join-Path $PSScriptRoot 'payload.py') $wixPayload $wxs
Check ($LASTEXITCODE -eq 0) 'inventaire WiX fixture'
[xml]$wixXml = Get-Content -Raw -LiteralPath $wxs
$workerFiles = @($wixXml.SelectNodes("//*[local-name()='File']") | Where-Object { $_.Source -like '*kvp-openvpn-client-worker.exe' })
Check ($workerFiles.Count -eq 1) 'worker présent une fois dans le payload WiX'

# Verify orchestration without invoking the signing script or making an MSI.
$buildScript = Get-Content -Raw (Join-Path $PSScriptRoot 'Build-SignedClient.ps1')
$versionCheck = $buildScript.IndexOf('foreach($path in $owned){if([version]')
$appendWorker = $buildScript.IndexOf("`$owned += (Join-Path `$payload 'service/kvp-openvpn-client-worker.exe')")
$signWorker = $buildScript.IndexOf('& $sign -CertificatePath $CertificatePath -ArtifactPath $owned')
Check ($versionCheck -ge 0 -and $appendWorker -gt $versionCheck -and $signWorker -gt $appendWorker) 'worker signé après contrôle FileVersion des binaires gérés'
Write-Output "PASS: $checks contrôles sur fixtures ; aucune signature ni création MSI."
