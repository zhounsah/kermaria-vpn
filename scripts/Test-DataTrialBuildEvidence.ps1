# LAB_ONLY: read-only gate. No driver installation, signing or build execution.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$evidence = Join-Path $repo 'lab\evidence\phase10c-wdk\p10-linkwired-24a9b7e-01\summary.json'
if (-not (Test-Path -LiteralPath $evidence)) { throw 'Missing current WDK guest build summary' }
$summary = Get-Content -LiteralPath $evidence -Raw | ConvertFrom-Json
$sourceSpecs = @(':(glob)windows/driver/*.c', ':(glob)windows/driver/*.h', ':(glob)windows/driver/*.inc', ':(glob)windows/driver/*.vcxproj', ':(glob)windows/driver/package/**')
$sourceCommit = (& git -C $repo log -1 --format=%H -- @sourceSpecs).Trim()
if ($LASTEXITCODE -ne 0) { throw 'Git revision unavailable' }
$sourceMatches = $sourceCommit -eq $summary.SourceCommit
$sourceDirty = @(git -C $repo status --porcelain -- @sourceSpecs).Count -ne 0
foreach ($key in @('DebugExitCode','ReleaseExitCode','CandidateDebugExitCode','CandidateReleaseExitCode','InfVerifWExitCode')) {
  if ([string]$summary.$key -ne '0') { throw ('Standard/candidate build failed: ' + $key) }
}
if ($summary.SignMode -ne 'Off' -or $summary.DriverInstallAttempted -ne $false) { throw 'Unexpected build mode' }
if ($summary.SourceArchiveSHA256 -ne '3CB10966358841865A96074CD99404203D0019311C1E3D84A40DAC4492DBB76B' -or
    $summary.InfUnchanged -ne $true -or
    $summary.InfSHA256Before -ne $summary.InfSHA256After) {
  throw 'Guest source archive or INF integrity not verified'
}
$manifestPath = Join-Path (Split-Path -Parent $evidence) 'files-sha256.json'
if (-not (Test-Path -LiteralPath $manifestPath)) { throw 'Missing complete WDK evidence hash manifest' }
$manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
if ($manifest.SourceCommit -ne $summary.SourceCommit -or $manifest.Files.Count -ne 28 -or
    $manifest.GuestSummarySHA256 -ne '36493C2258D1268C4F5D663413123B449D9F31E83D187D03252BE417E2545717') {
  throw 'WDK guest provenance or complete file list invalid'
}
$seen = @{}
foreach ($entry in $manifest.Files) {
  $name = [string]$entry.Name
  if ($name -notmatch '^[A-Za-z0-9_.-]+$' -or $seen.ContainsKey($name)) {
    throw 'WDK evidence contains unsafe or duplicate filename'
  }
  $seen[$name] = $true
  $path = Join-Path (Split-Path -Parent $evidence) $name
  if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw ('Missing WDK proof: ' + $name) }
  if ((Get-Item -LiteralPath $path).Length -ne [int64]$entry.Bytes -or
      (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $entry.SHA256) {
    throw ('WDK evidence checksum mismatch: ' + $name)
  }
}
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
  StandardCandidateWdk = if ($sourceDirty) { 'SOURCE_DIRTY' } elseif ($sourceMatches) { 'PASS_COMPLETE_LOCAL_EVIDENCE' } else { 'STALE_FOR_CURRENT_SOURCES' }
  TrialBuild = if ($sourceDirty) { 'SOURCE_DIRTY' } elseif ($matching.Count -gt 0) { 'MATCHING_MANIFEST_REQUIRES_GUEST_HASH_CHECK' } else { 'MISSING_FOR_CURRENT_SOURCES' }
  LatestWdkEvidenceFile = $evidence
  LocalWdkEvidenceComplete = $true
  LocalWdkEvidenceMatchesCurrentSource = ($sourceMatches -and -not $sourceDirty)
  MatchingTrialManifests = $matching.Count
  OldTrialManifests = $manifests.Count - $matching.Count
  TrialInstallAuthorized = $false
  ReadOnly = $true
}
Write-Output ($result | ConvertTo-Json -Compress)
if ($sourceDirty -or -not $sourceMatches -or $matching.Count -eq 0) { exit 2 }
exit 0
