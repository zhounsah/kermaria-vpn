param([Parameter(Mandatory=$true)][string]$IntegrationRef)
$ErrorActionPreference = 'Stop'
$expected = '70b1710db041ce7cc23ac3cbcc5b97ef70d6fa1a'
$actual = (& git rev-parse --verify "$IntegrationRef^{commit}")
if ($LASTEXITCODE -ne 0) { throw 'Reference integration introuvable.' }
& git diff --quiet $expected $actual -- windows/driver
$diffCode = $LASTEXITCODE
if ($diffCode -gt 1) { throw "git diff a échoué : $diffCode" }
$dirty = @(& git status --porcelain --untracked-files=all -- windows/driver)
if ($LASTEXITCODE -ne 0) { throw 'git status a échoué.' }
$result = [ordered]@{SourceCommit=$expected;IntegrationCommit=$actual;DriverTreeUnchanged=($diffCode -eq 0);DriverWorktreeClean=($dirty.Count -eq 0);DirtyPaths=$dirty;Gate=if($diffCode -eq 0 -and $dirty.Count -eq 0){'PROVENANCE_MATCH_ONLY'}else{'STALE_OR_DIRTY_NO_GO'}}
$result | ConvertTo-Json -Depth 4
if ($diffCode -ne 0 -or $dirty.Count -ne 0) { exit 1 }
