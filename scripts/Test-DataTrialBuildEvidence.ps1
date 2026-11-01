# LAB_ONLY: read-only gate. No driver installation, signing or build execution.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$evidence = Join-Path $repo 'lab\evidence\phase10c-wdk\p10-txstats-84a45f4-01\summary.json'
if (-not (Test-Path -LiteralPath $evidence)) { throw 'Missing WDK candidate summary' }
$summary = Get-Content -LiteralPath $evidence -Raw | ConvertFrom-Json
$sourceCommit = (git -C $repo log -1 --format=%H -- windows/driver).Trim()
if ($LASTEXITCODE -ne 0) { throw 'Git revision unavailable' }
if ($sourceCommit -ne $summary.SourceCommit) { throw 'WDK standard evidence does not match driver sources' }
if (@(git -C $repo status --porcelain -- windows/driver).Count -ne 0) { throw 'Driver source dirty' }
foreach ($key in @('DebugExitCode','ReleaseExitCode','CandidateDebugExitCode','CandidateReleaseExitCode','InfVerifWExitCode')) {
  if ([string]$summary.$key -ne '0') { throw ('Standard/candidate build failed: ' + $key) }
}
if ($summary.SignMode -ne 'Off' -or $summary.DriverInstallAttempted -ne $false) { throw 'Unexpected build mode' }
$evidenceRoot = Join-Path $repo 'lab\evidence\phase10-realdata-trial'
$manifests = @(Get-ChildItem -LiteralPath $evidenceRoot -Recurse -File -Filter 'trial-manifest.json')
$matching = @($manifests | Where-Object {
  try {
    $m = Get-Content -LiteralPath $_.FullName -Raw | ConvertFrom-Json
    ($m.SourceCommit -eq $sourceCommit -and $m.TrialDebugExitCode -eq '0' -and
      $m.TrialReleaseExitCode -eq '0' -and $m.Signing -eq 'Off' -and
      $m.DriverInstalled -eq $false -and
      @($m.Artifacts | Where-Object { $_.Name -eq 'KermariaVpnLabDataTrial.sys' -and $_.Length -gt 0 }).Count -eq 2)
  } catch { $false }
})
$result = [pscustomobject]@{
  SourceCommit = $sourceCommit
  StandardCandidateWdk = 'PASS'
  TrialBuild = if ($matching.Count -gt 0) { 'MATCHING_MANIFEST_REQUIRES_GUEST_HASH_CHECK' } else { 'MISSING_FOR_CURRENT_SOURCES' }
  MatchingTrialManifests = $matching.Count
  OldTrialManifests = $manifests.Count - $matching.Count
  TrialInstallAuthorized = $false
  ReadOnly = $true
}
Write-Output ($result | ConvertTo-Json -Compress)
if ($matching.Count -eq 0) { exit 2 }
exit 0
