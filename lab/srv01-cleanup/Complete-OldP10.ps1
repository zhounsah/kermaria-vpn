$ErrorActionPreference='Stop'
if($env:COMPUTERNAME -ne 'KERMARIA-SRV-01' -or [guid](Get-CimInstance Win32_ComputerSystemProduct).UUID -ne [guid]'4C4C4544-004C-4E10-8053-B7C04F563333'){throw 'Hote different'}
$e='F:\KermariaVPN\CleanupEvidence\OldP10-20261110'
$b=Get-Content -LiteralPath "$e\before.json" -Raw|ConvertFrom-Json
function Canon([string]$p){([IO.Path]::GetFullPath($p) -replace '\\+','\').TrimEnd('\')}
$roots=@($b.targets|ForEach-Object {Canon $_[2]})
function Inside([string]$p){$p=Canon $p;foreach($r in $roots){if($p.StartsWith($r+'\',[StringComparison]::OrdinalIgnoreCase)){return $true}};return $false}
foreach($t in $b.targets){if(Get-VM -Id $t[0] -ErrorAction SilentlyContinue){throw 'VM encore presente'}}
$cache=@{};$checked=0
foreach($v in @(Get-VM)){
 $ds=@(Get-VMHardDiskDrive -VM $v)
 foreach($s in @(Get-VMSnapshot -VM $v)){$ds+=@(Get-VMHardDiskDrive -VMSnapshot $s)}
 foreach($d in $ds){$p=$d.Path;$seen=@{};while($p){$p=Canon $p;if(Inside $p){throw 'Reference externe vers cible'};if($seen.ContainsKey($p)){throw 'Cycle'};$seen[$p]=$true;if(!(Test-Path -LiteralPath $p)){break};if(!$cache.ContainsKey($p)){$cache[$p]=(Get-VHD -Path $p).ParentPath;$checked++};$p=$cache[$p]}}
}
$freeBefore=(Get-Volume -DriveLetter F).SizeRemaining
$removedNow=@()
foreach($f in $b.files){$p=Canon $f.FullName;if(!(Inside $p)){throw 'Chemin hors cible'};if(Test-Path -LiteralPath $p){for($n=Get-Item -LiteralPath $p;$null -ne $n;$n=if($n -is [IO.DirectoryInfo]){$n.Parent}else{$n.Directory}){if(($n.Attributes-band[IO.FileAttributes]::ReparsePoint)-ne0){throw 'Reparse point'}};Remove-Item -LiteralPath $p -Force;$removedNow+=$p};if(Test-Path -LiteralPath $p){throw 'Suppression non confirmee'}}
$result=[ordered]@{removedVms=@($b.targets|ForEach-Object {$_[1]});removedDiskCount=@($b.files).Count;removedDisks=@($b.files|ForEach-Object {Canon $_.FullName});explicitlyDeletedInCompletion=$removedNow;freeBeforeCompletion=$freeBefore;freeAfter=(Get-Volume -DriveLetter F).SizeRemaining;outsideUniquePathsChecked=$checked;remainingVmCount=0;remainingDiskCount=0;preserved='WDK V213 production; non-disk files retained'}
$result|ConvertTo-Json -Depth 6|Set-Content -LiteralPath "$e\after.json" -Encoding UTF8
[pscustomobject]@{RemovedVmCount=$result.removedVms.Count;ManifestDiskCount=$result.removedDiskCount;ExplicitlyDeletedNow=$removedNow.Count;RemainingDisks=0;FreeAfter=$result.freeAfter}|ConvertTo-Json
