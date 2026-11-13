$ErrorActionPreference='Stop'
if($env:COMPUTERNAME -ne 'KERMARIA-SRV-01' -or [guid](Get-CimInstance Win32_ComputerSystemProduct).UUID -ne [guid]'4C4C4544-004C-4E10-8053-B7C04F563333'){throw 'Hôte différent'}
$targets=@(
 @('6ccfd791-95fb-407e-8836-0f16d4f20d7e','KVP-P10-CLIENT-B','F:\KermariaVPN\VM\KVP-P10-CLIENT-B'),
 @('69cc8775-23ae-4651-90e7-1804cf8ad68b','KVP-P10D-C2-DISPOSABLE-20261104','F:\KVP-P10D-C2-DISPOSABLE-20261104'),
 @('06f935d6-4d99-4162-88a4-d347faa6e928','KVP-P10E-ROLLBACK-R-20261104','F:\KVP-P10E-ROLLBACK-R-20261104'),
 @('40900de7-8bf6-434e-8575-e626c52ecd14','KVP-P10-NDIS-QUAL-01','F:\KermariaVPN\VM\KVP-P10-NDIS-QUAL-01'),
 @('d581af1b-7270-4374-a5db-fe4f71283374','KVP-P10-NDIS-TEST-01','F:\KermariaVPN\VM\KVP-P10-NDIS-TEST-01'),
 @('c31f4734-7a60-4851-8925-a4c70175a0e1','KVP-P10-SERVER','F:\KermariaVPN\VM\KVP-P10-SERVER'),
 @('f3449f28-bf6d-44e1-9041-d376dcfae087','KVP-P10-WPF-NATIVE-20261105','F:\KVP-P10-WPF-NATIVE-20261105')
)
function Canonical([string]$p){([IO.Path]::GetFullPath($p) -replace '\\+','\').TrimEnd('\')}
$roots=@($targets|ForEach-Object {Canonical $_[2]})
function Within([string]$p){$p=Canonical $p;foreach($r in $roots){if($p.StartsWith($r+'\',[StringComparison]::OrdinalIgnoreCase)){return $true}};return $false}
function NoReparse([string]$p){for($n=Get-Item -LiteralPath $p;$null -ne $n; $n=if($n -is [IO.DirectoryInfo]){$n.Parent}else{$n.Directory}){if(($n.Attributes-band[IO.FileAttributes]::ReparsePoint)-ne0){throw 'Chemin redirigé'}}}
$before=(Get-Volume -DriveLetter F).SizeRemaining
$selected=@(foreach($t in $targets){$v=Get-VM -Id $t[0];if($v.Name -cne $t[1] -or $v.State.ToString() -notin @('Off','Saved','Running')){throw 'Identité ou état modifié'};if(!(Canonical $v.Path).StartsWith((Canonical $t[2]),[StringComparison]::OrdinalIgnoreCase)){throw 'Configuration hors cible'};NoReparse $t[2];$v})
$selectedIds=@($selected|ForEach-Object {$_.Id.ToString()})
$checked=0;$missing=@();$parentCache=@{}
foreach($v in @(Get-VM|Where-Object {$_.Id.ToString() -notin $selectedIds})){
 $disks=@(Get-VMHardDiskDrive -VM $v)
 foreach($s in @(Get-VMSnapshot -VM $v)){$disks+=@(Get-VMHardDiskDrive -VMSnapshot $s)}
 foreach($d in $disks){$p=$d.Path;$seen=@{};while($p){$p=Canonical $p;if(Within $p){throw ('Disque partagé avec '+$v.Name)};if($seen.ContainsKey($p)){throw 'Cycle VHD'};$seen[$p]=$true;if(!(Test-Path -LiteralPath $p)){$missing+=$p;break};$checked++;if(!$parentCache.ContainsKey($p)){$parentCache[$p]=(Get-VHD -Path $p).ParentPath};$p=$parentCache[$p]}}
}
$files=@(foreach($r in $roots){Get-ChildItem -LiteralPath $r -Recurse -File | Where-Object Extension -in @('.vhdx','.avhdx')})
foreach($f in $files){if(!(Within $f.FullName)){throw 'Disque hors cible'};NoReparse $f.FullName}
$evidence='F:\KermariaVPN\CleanupEvidence\OldP10-20261110'
New-Item -ItemType Directory -Path $evidence -Force | Out-Null
[ordered]@{host=$env:COMPUTERNAME;targets=$targets;files=@($files|Select-Object FullName,Length);outsidePathsChecked=$checked;missingOutside=@($missing|Select-Object -Unique)}|ConvertTo-Json -Depth 6|Set-Content -LiteralPath (Join-Path $evidence 'before.json') -Encoding UTF8
$removed=@();foreach($v in $selected){$name=$v.Name;if($v.State.ToString() -eq 'Running'){Stop-VM -VM $v -TurnOff -Force};$current=Get-VM -Id $v.Id;if($current.State.ToString() -notin @('Off','Saved')){throw 'VM non arretee'};Remove-VM -VM $current -Force;$removed+=$name}
$deleted=@();foreach($f in $files){if(Test-Path -LiteralPath $f.FullName){if(!(Within $f.FullName)){throw 'Cible modifiée'};NoReparse $f.FullName;Remove-Item -LiteralPath $f.FullName -Force};if(Test-Path -LiteralPath $f.FullName){throw 'Suppression non confirmée'};$deleted+=$f.FullName}
foreach($id in $selectedIds){if(Get-VM -Id $id -ErrorAction SilentlyContinue){throw 'VM encore présente'}}
$result=[ordered]@{removedVms=$removed;removedDiskCount=$deleted.Count;removedDisks=$deleted;freeBefore=$before;freeAfter=(Get-Volume -DriveLetter F).SizeRemaining;outsidePathsChecked=$checked;missingOutside=@($missing|Select-Object -Unique);preserved='WDK V213 production; non-disk files retained'}
$result|ConvertTo-Json -Depth 5|Set-Content -LiteralPath (Join-Path $evidence 'after.json') -Encoding UTF8
$result|ConvertTo-Json -Depth 5 -Compress
