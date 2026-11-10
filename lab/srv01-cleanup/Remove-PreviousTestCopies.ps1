$ErrorActionPreference='Stop'
if($env:COMPUTERNAME -ne 'KERMARIA-SRV-01' -or [guid](Get-CimInstance Win32_ComputerSystemProduct).UUID -ne [guid]'4C4C4544-004C-4E10-8053-B7C04F563333'){throw 'Hôte différent'}
$targets=@(
 @('36d1f9fc-226d-4acd-aa41-b363e176eb66','KVP-P10-CLIENT-B-RESTORE-20261107','F:\KermariaVPN\Recovery\Restores-20261107\KVP-P10-CLIENT-B'),
 @('c89338f6-9e5d-4aed-98a8-cd76658419e7','KVP-P10-NDIS-QUAL-RESTORE-20261107','F:\KermariaVPN\Recovery\Restores-20261107\KVP-P10-NDIS-QUAL-01'),
 @('34a50c6f-d3f2-47f5-baa6-ee67d8cae89e','KVP-P10-NDIS-TEST-RESTORE-20261107','F:\KermariaVPN\Recovery\Restores-20261107\KVP-P10-NDIS-TEST-01'),
 @('9a4b20cb-4bd9-47cd-97a0-e89703e119af','KVP-P10-SERVER-CURRENT-VERIFY-20261107','F:\KermariaVPN\Recovery\Restores-20261107\KVP-P10-SERVER-CURRENT-VERIFY-20261107'),
 @('0dd01d15-a487-40e0-956a-bd07318ab7d5','KVP-RC2-MSI-QUAL-01','F:\KermariaVPN\VM\KVP-RC2-MSI-QUAL-01'),
 @('a7dc1752-04e2-4854-9e35-e293e7ba4345','KVP-RC2-MSI-QUAL-CLONE-20261107','F:\KermariaVPN\VM\KVP-RC2-MSI-QUAL-CLONE-20261107')
)
function Canonical([string]$p){([IO.Path]::GetFullPath($p) -replace '\\+','\').TrimEnd('\')}
$roots=@($targets|ForEach-Object {Canonical $_[2]})
function Within([string]$p){$p=Canonical $p;foreach($r in $roots){if($p.StartsWith($r+'\',[StringComparison]::OrdinalIgnoreCase)){return $true}};return $false}
function NoReparse([string]$p){for($n=Get-Item -LiteralPath $p;$null -ne $n; $n=if($n -is [IO.DirectoryInfo]){$n.Parent}else{$n.Directory}){if(($n.Attributes-band[IO.FileAttributes]::ReparsePoint)-ne0){throw 'Chemin redirigé'}}}
$before=(Get-Volume -DriveLetter F).SizeRemaining
$selected=@(foreach($t in $targets){$v=Get-VM -Id $t[0];if($v.Name -cne $t[1] -or $v.State.ToString() -notin @('Off','Saved')){throw 'Identité ou état modifié'};if(!(Canonical $v.Path).StartsWith((Canonical $t[2]),[StringComparison]::OrdinalIgnoreCase)){throw 'Configuration hors cible'};NoReparse $t[2];$v})
$selectedIds=@($selected|ForEach-Object {$_.Id.ToString()})
$checked=0;$missing=@()
foreach($v in @(Get-VM|Where-Object {$_.Id.ToString() -notin $selectedIds})){
 $disks=@(Get-VMHardDiskDrive -VM $v)
 foreach($s in @(Get-VMSnapshot -VM $v)){$disks+=@(Get-VMHardDiskDrive -VMSnapshot $s)}
 foreach($d in $disks){$p=$d.Path;$seen=@{};while($p){$p=Canonical $p;if(Within $p){throw ('Disque partagé avec '+$v.Name)};if($seen.ContainsKey($p)){throw 'Cycle VHD'};$seen[$p]=$true;if(!(Test-Path -LiteralPath $p)){$missing+=$p;break};$checked++;$p=(Get-VHD -Path $p).ParentPath}}
}
$files=@(foreach($r in $roots){Get-ChildItem -LiteralPath $r -Recurse -File | Where-Object Extension -in @('.vhdx','.avhdx')})
foreach($f in $files){if(!(Within $f.FullName)){throw 'Disque hors cible'};NoReparse $f.FullName}
$evidence='F:\KermariaVPN\CleanupEvidence\OffCopies-20261110'
New-Item -ItemType Directory -Path $evidence -Force | Out-Null
[ordered]@{host=$env:COMPUTERNAME;targets=$targets;files=@($files|Select-Object FullName,Length);outsidePathsChecked=$checked;missingOutside=@($missing|Select-Object -Unique)}|ConvertTo-Json -Depth 6|Set-Content -LiteralPath (Join-Path $evidence 'before.json') -Encoding UTF8
$removed=@();foreach($v in $selected){$name=$v.Name;Remove-VM -VM $v -Force;$removed+=$name}
$deleted=@();foreach($f in $files){if(Test-Path -LiteralPath $f.FullName){if(!(Within $f.FullName)){throw 'Cible modifiée'};NoReparse $f.FullName;Remove-Item -LiteralPath $f.FullName -Force};if(Test-Path -LiteralPath $f.FullName){throw 'Suppression non confirmée'};$deleted+=$f.FullName}
foreach($id in $selectedIds){if(Get-VM -Id $id -ErrorAction SilentlyContinue){throw 'VM encore présente'}}
$result=[ordered]@{removedVms=$removed;removedDiskCount=$deleted.Count;removedDisks=$deleted;freeBefore=$before;freeAfter=(Get-Volume -DriveLetter F).SizeRemaining;outsidePathsChecked=$checked;missingOutside=@($missing|Select-Object -Unique);preserved='WDK V213 production; non-disk files retained'}
$result|ConvertTo-Json -Depth 5|Set-Content -LiteralPath (Join-Path $evidence 'after.json') -Encoding UTF8
$result|ConvertTo-Json -Depth 5 -Compress
