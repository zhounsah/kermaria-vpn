# LAB_ONLY: regression test of the read-only DATA_TRIAL evidence gate.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$repo=(Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$script=Join-Path $PSScriptRoot 'Test-DataTrialBuildEvidence.ps1'
$sourceSpecs = @(':(glob)windows/driver/*.c', ':(glob)windows/driver/*.h', ':(glob)windows/driver/*.inc', ':(glob)windows/driver/*.vcxproj', ':(glob)windows/driver/package/**')
$expected=(& git -C $repo log -1 --format=%H -- @sourceSpecs).Trim()
if($LASTEXITCODE -ne 0){throw 'Git unavailable'}
$archived=Get-Content -LiteralPath (Join-Path $repo 'lab\evidence\phase10c-wdk\p10-linkwired-24a9b7e-01\summary.json') -Raw | ConvertFrom-Json
$expectedWdk=if($expected -eq $archived.SourceCommit){'PASS_COMPLETE_LOCAL_EVIDENCE'}else{'STALE_FOR_CURRENT_SOURCES'}
$output=@(& powershell.exe -NoProfile -File $script 2>&1)
$exit=$LASTEXITCODE
if($exit -ne 2){throw ('Expected missing DATA_TRIAL exit=2, got '+$exit)}
$record=($output -join [Environment]::NewLine)|ConvertFrom-Json
if($record.SourceCommit -ne $expected -or
   $record.StandardCandidateWdk -ne $expectedWdk -or
   $record.TrialBuild -ne 'MISSING_FOR_CURRENT_SOURCES' -or
   $record.MatchingTrialManifests -ne 0 -or
   $record.LocalWdkEvidenceComplete -ne $true -or
   $record.LocalWdkEvidenceMatchesCurrentSource -ne ($expected -eq $archived.SourceCommit) -or
   $record.TrialInstallAuthorized -ne $false -or $record.ReadOnly -ne $true){
  throw 'Readiness gate unexpectedly claims DATA_TRIAL qualification'
}
Write-Output ('LAB_ONLY gate self-test PASS; source '+$expected.Substring(0,7)+'; WDK '+$expectedWdk+'; DATA_TRIAL unavailable as expected')
exit 0
