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
function Test-CurrentTrialManifest([IO.FileInfo]$File) {
  $directory = $File.DirectoryName
  $m = Get-Content -LiteralPath $File.FullName -Raw | ConvertFrom-Json
  if ($m.SourceCommit -ne $sourceCommit) { return $false }
  if ($m.RunId -notmatch '^p10-[a-z0-9-]+$' -or $m.RunId -ne ($File.Directory.Name -replace '^wdk-','') -or
      $m.SourceArchiveSHA256 -notmatch '^[A-Fa-f0-9]{64}$' -or
      $m.RunnerSHA256 -ne (Get-FileHash (Join-Path $repo 'scripts\WDK-DataTrial-Run-Capture-LAB.cmd') -Algorithm SHA256).Hash -or
      $m.TrialDebugExitCode -ne '0' -or $m.TrialReleaseExitCode -ne '0' -or
      $m.Signing -ne 'Off' -or $m.DriverInstalled -ne $false) { throw 'Manifeste DATA_TRIAL courant invalide' }
  $run = Get-Content -LiteralPath (Join-Path $directory 'run.json') -Raw | ConvertFrom-Json
  if ($run.ExitCode -ne 0 -or $run.DebugExitCode -ne 0 -or $run.ReleaseExitCode -ne 0 -or
      $run.FilesVerified -le 0 -or $run.SourceArchiveSHA256 -ne $m.SourceArchiveSHA256 -or
      $run.RunnerSHA256 -ne $m.RunnerSHA256) { throw 'Résultat invité WDK incohérent' }
  $inventory = Get-Content -LiteralPath (Join-Path $directory 'files-sha256.json') -Raw | ConvertFrom-Json
  $expected = @('trial-Debug.log','trial-Debug.binlog','trial-Debug.exitcode',
    'trial-Release.log','trial-Release.binlog','trial-Release.exitcode')
  if ($inventory.Count -ne 10 -or @($m.Artifacts).Count -ne 4) { throw 'Inventaire DATA_TRIAL incomplet' }
  foreach ($name in $expected) {
    $record = @($inventory | Where-Object { $_.Name -eq $name -and -not $_.Configuration })
    $path = Join-Path $directory $name
    if ($record.Count -ne 1 -or -not (Test-Path -LiteralPath $path -PathType Leaf) -or
        (Get-Item -LiteralPath $path).Length -ne [long]$record[0].Length -or
        (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $record[0].SHA256) {
      throw "Preuve WDK locale différente de l'invité : $name"
    }
  }
  foreach ($configuration in @('Debug','Release')) {
    if ((Get-Content -LiteralPath (Join-Path $directory "trial-$configuration.exitcode") -Raw).Trim() -ne '0') {
      throw "Code WDK $configuration non nul"
    }
    $log = Get-Content -LiteralPath (Join-Path $directory "trial-$configuration.log") -Raw
    if ($log -notmatch '0 Avertissement\(s\)' -or $log -notmatch '0 Erreur\(s\)' -or
        $log -match '(?im)^\s*[1-9][0-9]*\s+(Avertissement|Erreur)\(s\)') {
      throw "Journal WDK $configuration non propre"
    }
    foreach ($extension in @('sys','pdb')) {
      $name = "KermariaVpnLabDataTrial.$extension"
      $record = @($m.Artifacts | Where-Object { $_.Configuration -eq $configuration -and $_.Name -eq $name })
      $guest = @($inventory | Where-Object { $_.Configuration -eq $configuration -and $_.Name -eq $name })
      $local = Join-Path $env:LOCALAPPDATA "KermariaVPN\BuildRuns\$($m.RunId)\artifacts\$configuration\$name"
      if ($record.Count -ne 1 -or $guest.Count -ne 1 -or $record[0].Location -ne 'OutsideGit' -or
          $record[0].SHA256 -ne $guest[0].SHA256 -or [long]$record[0].Length -ne [long]$guest[0].Length -or
          -not (Test-Path -LiteralPath $local -PathType Leaf) -or
          (Get-Item -LiteralPath $local).Length -ne [long]$record[0].Length -or
          (Get-FileHash -LiteralPath $local -Algorithm SHA256).Hash -ne $record[0].SHA256) {
        throw "SYS/PDB $configuration absent ou différent de l'invité"
      }
    }
  }
  return $true
}
$matching = @($manifests | Where-Object { Test-CurrentTrialManifest $_ })
$result = [pscustomobject]@{
  SourceCommit = $sourceCommit
  StandardCandidateWdk = if ($sourceDirty) { 'SOURCE_DIRTY' } elseif ($sourceMatches) { 'PASS_COMPLETE_LOCAL_EVIDENCE' } else { 'STALE_FOR_CURRENT_SOURCES' }
  TrialBuild = if ($sourceDirty) { 'SOURCE_DIRTY' } elseif ($matching.Count -gt 0) { 'PASS_LOCAL_AND_GUEST_HASH_MANIFEST' } else { 'MISSING_FOR_CURRENT_SOURCES' }
  LatestWdkEvidenceFile = $evidence
  LocalWdkEvidenceComplete = $true
  LocalWdkEvidenceMatchesCurrentSource = ($sourceMatches -and -not $sourceDirty)
  MatchingTrialManifests = $matching.Count
  OldTrialManifests = $manifests.Count - $matching.Count
  TrialInstallAuthorized = $false
  ReadOnly = $true
}
Write-Output ($result | ConvertTo-Json -Compress)
if ($sourceDirty -or $matching.Count -eq 0) { exit 2 }
exit 0
