param([Parameter(Mandatory=$true)][string]$ObservationPath)
$ErrorActionPreference = 'Stop'
$manifest=Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'manifest.json') | ConvertFrom-Json
$observation=Get-Content -Raw -LiteralPath $ObservationPath | ConvertFrom-Json
$checks=@(foreach($expected in $manifest.files){
    $matches=@($observation.Files | Where-Object Name -eq $expected.name)
    [pscustomobject]@{Name=$expected.name;ExactMatch=($matches.Count -eq 1 -and $matches[0].SHA256 -eq $expected.sha256 -and $matches[0].Length -eq $expected.length)}
})
$ok=@($checks | Where-Object { -not $_.ExactMatch }).Count -eq 0
[pscustomobject]@{ObservedUtc=$observation.Utc;Files=$checks;AllMatch=$ok;InstallationGate='NO_GO_SIGNATURE_AND_ROLLBACK_NOT_PROVEN'} | ConvertTo-Json -Depth 4
if(-not $ok){exit 1}
