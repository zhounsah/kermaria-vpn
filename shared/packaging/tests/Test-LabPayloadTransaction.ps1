param([Parameter(Mandatory)][string]$FixtureRoot,[Parameter(Mandatory)][string]$EvidencePath)
$ErrorActionPreference='Stop'; Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot '..\LabPayloadTransaction.ps1')
$root=Assert-LabPath $FixtureRoot
if ((Split-Path $root -Leaf) -notmatch '^run-[a-f0-9]{32}$' -or (Test-Path -LiteralPath $root)) { throw 'Fresh run-specific fixture root required.' }
New-Item -ItemType Directory -Path $root | Out-Null
$pkg=Join-Path $root 'package'; $install=Join-Path $root 'install'; $data=Join-Path $root 'data'; $txroot=Join-Path $root 'transactions'
New-Item -ItemType Directory -Path $pkg,$data | Out-Null
foreach($name in @('profile.opaque','key.placeholder','journal.placeholder')) { [IO.File]::WriteAllText((Join-Path $data $name),'SYNTHETIC LAB_ONLY_NO_RUNTIME NON_AUTHORIZATION') }
$dataBefore=@(Get-ChildItem -LiteralPath $data -File | Sort-Object Name | ForEach-Object { "$($_.Name):$((Get-FileHash -LiteralPath $_.FullName).Hash)" })
$results=[Collections.Generic.List[object]]::new()
function Check([string]$Name,[scriptblock]$Body) { try { & $Body; $script:results.Add([ordered]@{test=$Name;result='PASS'}) } catch { $script:results.Add([ordered]@{test=$Name;result='FAIL';error=$_.Exception.Message}); throw } }
function Expect-Failure([scriptblock]$Body) { $failed=$false; try { & $Body | Out-Null } catch { $failed=$true }; if (-not $failed) { throw 'Expected a refusal.' } }
function Manifest { ,@([pscustomobject]@{path='app.bin';sha256=(Get-FileHash -LiteralPath (Join-Path $pkg 'app.bin')).Hash}) }
function Deploy($m,[string]$Failure='None') { Invoke-LabPayloadDeploy -ManifestFiles $m -PackageRoot $pkg -InstallRoot $install -DataRoot $data -TransactionRoot $txroot -InjectFailure $Failure -Scope LAB_ONLY_NO_RUNTIME }
function Contents { [IO.File]::ReadAllText((Join-Path $install 'app.bin')) }
[IO.File]::WriteAllText((Join-Path $pkg 'app.bin'),'SYNTHETIC_BINARY_V1')
Check 'fresh deploy' { $script:first=Deploy (Manifest); if ((Contents) -cne 'SYNTHETIC_BINARY_V1') { throw 'Unexpected install.' } }
Check 'repair' { $script:repair=Deploy (Manifest); if ((Contents) -cne 'SYNTHETIC_BINARY_V1') { throw 'Repair mismatch.' } }
[IO.File]::WriteAllText((Join-Path $pkg 'app.bin'),'SYNTHETIC_BINARY_V2')
Check 'failure before rename preserves previous' { Expect-Failure { Deploy (Manifest) 'BeforeRename' }; if ((Contents) -cne 'SYNTHETIC_BINARY_V1') { throw 'Previous lost.' } }
Check 'failure after rename restores previous and retains candidate' {
    Expect-Failure { Deploy (Manifest) 'AfterRename' }
    if ((Contents) -cne 'SYNTHETIC_BINARY_V1') { throw 'Previous lost.' }
    $failed=@(Get-ChildItem -LiteralPath $txroot -Filter failed -Directory -Recurse)
    if ($failed.Count -ne 1 -or [IO.File]::ReadAllText((Join-Path $failed[0].FullName 'app.bin')) -cne 'SYNTHETIC_BINARY_V2') { throw 'Failed stage missing.' }
}
Check 'upgrade' { $script:upgrade=Deploy (Manifest); if ((Contents) -cne 'SYNTHETIC_BINARY_V2') { throw 'Upgrade mismatch.' } }
Check 'refuse stale rollback after newer upgrade' { Expect-Failure { Invoke-LabPayloadRollback -InstallRoot $install -DataRoot $data -TransactionRoot $txroot -TransactionId (Split-Path $repair -Leaf) -Scope LAB_ONLY_NO_RUNTIME }; if ((Contents) -cne 'SYNTHETIC_BINARY_V2') { throw 'Newer install changed.' } }
Check 'crash metadata recovery restores binaries' { Write-LabState $upgrade 'previous-moved' $install $true; Invoke-LabPayloadRollback -InstallRoot $install -DataRoot $data -TransactionRoot $txroot -TransactionId (Split-Path $upgrade -Leaf) -Scope LAB_ONLY_NO_RUNTIME; if ((Contents) -cne 'SYNTHETIC_BINARY_V1') { throw 'Rollback mismatch.' } }
Check 'refuse traversal' { Expect-Failure { Deploy @([pscustomobject]@{path='../app.bin';sha256=('0'*64)}) } }
Check 'refuse case duplicate' { $m=Manifest; Expect-Failure { Deploy @($m[0],[pscustomobject]@{path='APP.BIN';sha256=$m[0].sha256}) } }
Check 'refuse wrong hash' { Expect-Failure { Deploy @([pscustomobject]@{path='app.bin';sha256=('0'*64)}) } }
Check 'refuse secret extension' { Expect-Failure { Deploy @([pscustomobject]@{path='secret.pfx';sha256=('0'*64)}) } }
Check 'refuse missing inventory entry' { Expect-Failure { Deploy @([pscustomobject]@{path='missing.bin';sha256=('0'*64)}) } }
Check 'refuse unlisted directory' { New-Item -ItemType Directory -Path (Join-Path $pkg 'unlisted') | Out-Null; Expect-Failure { Deploy (Manifest) } }
Check 'refuse extra file' { $other=Join-Path $root 'other-package'; New-Item -ItemType Directory -Path $other | Out-Null; [IO.File]::WriteAllText((Join-Path $other 'extra.bin'),'SYNTHETIC'); $map=Get-LabManifestMap (Manifest); Expect-Failure { Assert-LabPayload $other $map } }
Check 'refuse reparse ancestor' { $link=Join-Path $root 'synthetic-junction'; New-Item -ItemType Junction -Path $link -Target $data | Out-Null; Expect-Failure { Assert-LabPath (Join-Path $link 'child') } }
Check 'refuse overlapping roots' { Expect-Failure { Invoke-LabPayloadRetire -InstallRoot $install -DataRoot (Join-Path $install 'data') -TransactionRoot $txroot -Scope LAB_ONLY_NO_RUNTIME } }
Check 'retire binaries keep data non native' { $script:retirement=Invoke-LabPayloadRetire -InstallRoot $install -DataRoot $data -TransactionRoot $txroot -Scope LAB_ONLY_NO_RUNTIME; if ((Test-Path -LiteralPath $install) -or -not (Test-Path -LiteralPath (Join-Path $retirement 'previous\app.bin'))) { throw 'Retirement mismatch.' } }
Check 'data bytes unchanged' { $after=@(Get-ChildItem -LiteralPath $data -File | Sort-Object Name | ForEach-Object { "$($_.Name):$((Get-FileHash -LiteralPath $_.FullName).Hash)" }); if (Compare-Object $dataBefore $after) { throw 'Synthetic data changed.' } }
$evidence=[ordered]@{scope='LAB_ONLY_NO_RUNTIME';kind='powershell-filesystem-test-not-msi';fixtureRoot=$root;results=@($results);dataHashes=$dataBefore;testCount=$results.Count;nativeMsi=$false;servicesTouched=$false}
$evidence | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $EvidencePath -Encoding UTF8
"PASS $($results.Count) tests; evidence: $EvidencePath"
