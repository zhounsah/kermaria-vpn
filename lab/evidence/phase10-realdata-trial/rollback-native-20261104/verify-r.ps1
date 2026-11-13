$ErrorActionPreference='Stop'
$evidence='lab/evidence/phase10-realdata-trial/rollback-native-20261104'
$created=Get-Content -Raw -LiteralPath (Join-Path $evidence 'r-created.json') | ConvertFrom-Json
$credential=Import-Clixml -LiteralPath (Join-Path $evidence 'r-local.cred.xml')
$hostSession=New-PSSession -ComputerName 'KERMARIA-SRV-01.home.bzh'
try {
 $vmId=[guid]$created.Id
 $diskPath=[string]$created.Disk
 $guard={param($id,$path)
  $vm=Get-VM -Id $id
  if($vm.Name -ne 'KVP-P10E-ROLLBACK-R-20261104' -or $vm.Generation -ne 2) {throw 'Wrong VM'}
  if(@(Get-VMNetworkAdapter -VM $vm).Count -ne 0) {throw 'Unexpected NIC'}
  $disks=@(Get-VMHardDiskDrive -VM $vm)
  if($disks.Count -ne 1 -or $disks[0].Path -ne $path) {throw 'Unexpected disk chain'}
  $vm
 }
 $start=Invoke-Command -Session $hostSession -ArgumentList $vmId,$diskPath,$guard.ToString() -ScriptBlock {param($id,$path,$g) $vm=& ([scriptblock]::Create($g)) $id $path;if($vm.State -ne 'Off'){throw 'Expected R Off'};Start-VM -VM $vm;[pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');VMId=$vm.Id;Action='start'}}
 $start | ConvertTo-Json -Depth 5 | Set-Content -Encoding utf8 -LiteralPath (Join-Path $evidence 'r-start.json')
 $ready=$false
 for($i=0;$i -lt 180;$i++) {
  try { $null=Invoke-Command -Session $hostSession -ArgumentList $vmId,$credential -ScriptBlock {param($id,$c) Invoke-Command -VMId $id -Credential $c -ScriptBlock { 'ready' } -ErrorAction Stop} -ErrorAction Stop;$ready=$true;break } catch { Start-Sleep -Seconds 5 }
 }
 if(-not $ready){throw 'Guest PowerShell Direct did not become ready in 15 minutes'}
 $before=Invoke-Command -Session $hostSession -ArgumentList $vmId,$credential,$diskPath,$guard.ToString() -ScriptBlock {param($id,$c,$p,$g)
  $vm=& ([scriptblock]::Create($g)) $id $p
  $guest=Invoke-Command -VMId $id -Credential $c -ScriptBlock {
   $dir='C:\LAB_ONLY\KVP-P10E-ROLLBACK-20261104'
   if(Test-Path -LiteralPath $dir){throw 'Witness path already exists'}
   New-Item -ItemType Directory -Path $dir | Out-Null
   [IO.File]::WriteAllText((Join-Path $dir 'witness-one.txt'),'KVP rollback baseline 2026-11-04',[Text.UTF8Encoding]::new($false))
   $ver=Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
   [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');Computer=$env:COMPUTERNAME;DisplayVersion=$ver.DisplayVersion;Build=$ver.CurrentBuildNumber;UBR=$ver.UBR;SecureBoot=Confirm-SecureBootUEFI;Tpm=Get-Tpm | Select-Object TpmPresent,TpmReady;BitLocker=Get-BitLockerVolume -MountPoint C: | Select-Object VolumeStatus,ProtectionStatus;Witness=(Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $dir 'witness-one.txt')).Hash;WitnessTwo=Test-Path -LiteralPath (Join-Path $dir 'witness-two.txt');Services=@(Get-Service -Name RpcSs,EventLog,Winmgmt | Sort-Object Name | Select-Object Name,Status,StartType)}
  }
  [pscustomobject]@{VMId=$vm.Id;Disk=$p;NICCount=@(Get-VMNetworkAdapter -VM $vm).Count;Guest=$guest}
 }
 $before | ConvertTo-Json -Depth 8 | Set-Content -Encoding utf8 -LiteralPath (Join-Path $evidence 'r-baseline.json')
 if($before.Guest.WitnessTwo -or -not $before.Guest.SecureBoot -or -not $before.Guest.Tpm.TpmReady){throw 'Baseline guest guard failed'}
 $checkpoint=Invoke-Command -Session $hostSession -ArgumentList $vmId,$diskPath,$guard.ToString() -ScriptBlock {param($id,$p,$g)
  $vm=& ([scriptblock]::Create($g)) $id $p
  Stop-VM -VM $vm -Force
  if((Get-VM -Id $id).State -ne 'Off'){throw 'R did not stop'}
  $name='KVP-R-PRE-WITNESS-20261104'
  Checkpoint-VM -VM $vm -SnapshotName $name
  $s=@(Get-VMSnapshot -VM (Get-VM -Id $id) | Where-Object Name -eq $name)
  if($s.Count -ne 1 -or $s[0].VMId -ne $id){throw 'Snapshot identity mismatch'}
  [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');VMId=$id;CheckpointId=$s[0].Id;Name=$s[0].Name;CreationTime=$s[0].CreationTime}
 }
 $checkpoint | ConvertTo-Json -Depth 5 | Set-Content -Encoding utf8 -LiteralPath (Join-Path $evidence 'r-checkpoint.json')
} finally { Remove-PSSession -Session $hostSession }
