$ErrorActionPreference='Stop'
$evidence='lab/evidence/phase10-realdata-trial/c2-vm-native-20261104'
$created=Get-Content -Raw -LiteralPath (Join-Path $evidence 'c2-created.json') | ConvertFrom-Json
$checkpoint=Get-Content -Raw -LiteralPath (Join-Path $evidence 'c2-checkpoint.json') | ConvertFrom-Json
$before=Get-Content -Raw -LiteralPath (Join-Path $evidence 'c2-baseline.json') | ConvertFrom-Json -AsHashtable
$credential=Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPC2Disposable.cred.xml')
$id=[guid]$created.Id
$checkpointId=[guid]$checkpoint.CheckpointId
if($id -ne [guid]$checkpoint.VMId){throw 'Evidence VM IDs differ'}
$session=New-PSSession -ComputerName 'KERMARIA-SRV-01.home.bzh'
$guard={param($id,$base)
 $vm=Get-VM -Id $id
 if($vm.Name -ne 'KVP-P10D-C2-DISPOSABLE-20261104' -or $vm.Generation -ne 2 -or @(Get-VMNetworkAdapter -VM $vm).Count -ne 1 -or (Get-VMNetworkAdapter -VM $vm).SwitchId -ne [guid]'f0e42b40-096d-4807-aa63-e3dc077f5a96' -or (Get-VMNetworkAdapter -VM $vm).Name -ne 'KVP-C2-Transport'){throw 'VM identity or isolation guard failed'}
 $drives=@(Get-VMHardDiskDrive -VM $vm)
 if($drives.Count -ne 1){throw 'Unexpected disks'}
 $path=$drives[0].Path;$chain=@()
 while($path){
  $vhd=Get-VHD -Path $path
  if(-not $vhd.Path.StartsWith('F:\KVP-P10D-C2-DISPOSABLE-20261104\',[StringComparison]::OrdinalIgnoreCase)){throw 'Disk outside R directory'}
  $chain+= $vhd.Path;$path=$vhd.ParentPath
 }
 if($chain[-1] -ne $base){throw 'R parent mismatch'}
 $vm
}
try {
 $started=Invoke-Command -Session $session -ArgumentList $id,$created.Disk,$guard.ToString() -ScriptBlock {param($id,$p,$g)$vm=& ([scriptblock]::Create($g)) $id $p;if($vm.State -ne 'Off'){throw 'Expected R Off'};Start-VM -VM $vm;[pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');VMId=$id;Action='start-after-checkpoint'}}
 $started | ConvertTo-Json | Set-Content -Encoding utf8 -LiteralPath (Join-Path $evidence 'c2-postcheckpoint-start.json')
 $ready=$false
 for($i=0;$i -lt 180;$i++){try{$null=Invoke-Command -Session $session -ArgumentList $id,$credential -ScriptBlock {param($id,$c)Invoke-Command -VMId $id -Credential $c -ScriptBlock {'ready'} -ErrorAction Stop} -ErrorAction Stop;$ready=$true;break}catch{Start-Sleep -Seconds 5}}
 if(-not $ready){throw 'Guest not ready after checkpoint'}
 $changed=Invoke-Command -Session $session -ArgumentList $id,$credential -ScriptBlock {param($id,$c)Invoke-Command -VMId $id -Credential $c -ScriptBlock {
  $dir='C:\LAB_ONLY\KVP-P10D-C2-ROLLBACK-20261104'
  [IO.File]::WriteAllText((Join-Path $dir 'witness-one.txt'),'KVP rollback changed after checkpoint',[Text.UTF8Encoding]::new($false))
  [IO.File]::WriteAllText((Join-Path $dir 'witness-two.txt'),'KVP rollback transient second witness',[Text.UTF8Encoding]::new($false))
  [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');One=(Get-FileHash -LiteralPath (Join-Path $dir 'witness-one.txt') -Algorithm SHA256).Hash;Two=(Get-FileHash -LiteralPath (Join-Path $dir 'witness-two.txt') -Algorithm SHA256).Hash}
 }}
 $changed | ConvertTo-Json -Depth 5 | Set-Content -Encoding utf8 -LiteralPath (Join-Path $evidence 'c2-changed.json')
 if($changed.One -eq $before.Guest.Witness -or -not $changed.Two){throw 'Witness mutation guard failed'}
 $restored=Invoke-Command -Session $session -ArgumentList $id,$created.Disk,$checkpointId,$guard.ToString() -ScriptBlock {param($id,$p,$sid,$g)
  $vm=& ([scriptblock]::Create($g)) $id $p
  $snap=@(Get-VMSnapshot -VM $vm | Where-Object Id -eq $sid)
  if($snap.Count -ne 1 -or $snap[0].VMId -ne $id -or $snap[0].Name -ne 'KVP-C2-PRE-WITNESS-20261104'){throw 'Checkpoint identity guard failed'}
  Stop-VM -VM $vm -Force
  if((Get-VM -Id $id).State -ne 'Off'){throw 'R did not shut down'}
  Restore-VMSnapshot -VMSnapshot $snap[0] -Confirm:$false
  $vm=& ([scriptblock]::Create($g)) $id $p
  [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');VMId=$id;CheckpointId=$sid;State=$vm.State.ToString();Action='restored'}
 }
 $restored | ConvertTo-Json -Depth 5 | Set-Content -Encoding utf8 -LiteralPath (Join-Path $evidence 'c2-restored.json')
 Invoke-Command -Session $session -ArgumentList $id,$created.Disk,$guard.ToString() -ScriptBlock {param($id,$p,$g)$vm=& ([scriptblock]::Create($g)) $id $p;if($vm.State -ne 'Off'){throw 'R state after restore unexpected'};Start-VM -VM $vm}
 $ready=$false
 for($i=0;$i -lt 180;$i++){try{$null=Invoke-Command -Session $session -ArgumentList $id,$credential -ScriptBlock {param($id,$c)Invoke-Command -VMId $id -Credential $c -ScriptBlock {'ready'} -ErrorAction Stop} -ErrorAction Stop;$ready=$true;break}catch{Start-Sleep -Seconds 5}}
 if(-not $ready){throw 'Guest not ready after restore'}
 $after=Invoke-Command -Session $session -ArgumentList $id,$credential,$created.Disk,$guard.ToString() -ScriptBlock {param($id,$c,$p,$g)
  $vm=& ([scriptblock]::Create($g)) $id $p
  $mac=(Get-VMNetworkAdapter -VM $vm).MacAddress; $guest=Invoke-Command -VMId $id -Credential $c -ArgumentList $mac -ScriptBlock { param($mac)
   $adapter=@(Get-NetAdapter | Where-Object {($_.MacAddress -replace '[:-]','') -eq $mac}); if($adapter.Count -ne 1){throw 'C2 guest adapter mismatch'}
   $idx=$adapter[0].ifIndex; $net=[pscustomobject]@{Mac=$adapter[0].MacAddress;IfIndex=$idx;Addresses=@(Get-NetIPAddress -InterfaceIndex $idx -AddressFamily IPv4 | Select-Object IPAddress,PrefixLength);DNS=@((Get-DnsClientServerAddress -InterfaceIndex $idx -AddressFamily IPv4).ServerAddresses);AllRoutes=@(Get-NetRoute -AddressFamily IPv4 | Select-Object DestinationPrefix,NextHop,InterfaceIndex);QualPing=(Test-Connection -ComputerName '198.18.10.3' -Count 1 -Quiet -ErrorAction SilentlyContinue);DefaultRoutes=@(Get-NetRoute -InterfaceIndex $idx -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue)}
   $dir='C:\LAB_ONLY\KVP-P10D-C2-ROLLBACK-20261104';$ver=Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
   $bitlocker=Get-BitLockerVolume -MountPoint C:
   [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');Network=$net;Computer=$env:COMPUTERNAME;DisplayVersion=$ver.DisplayVersion;Build=$ver.CurrentBuildNumber;UBR=$ver.UBR;SecureBoot=Confirm-SecureBootUEFI;Tpm=Get-Tpm | Select-Object TpmPresent,TpmReady;BitLocker=[pscustomobject]@{VolumeStatus=$bitlocker.VolumeStatus.ToString();ProtectionStatus=$bitlocker.ProtectionStatus.ToString()};Witness=(Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $dir 'witness-one.txt')).Hash;WitnessTwo=Test-Path -LiteralPath (Join-Path $dir 'witness-two.txt');Services=@(Get-Service -Name RpcSs,EventLog,Winmgmt | Sort-Object Name | Select-Object Name,@{n='StatusName';e={$_.Status.ToString()}},@{n='StartTypeName';e={$_.StartType.ToString()}})}
  }
  [pscustomobject]@{VMId=$vm.Id;NICCount=@(Get-VMNetworkAdapter -VM $vm).Count;HostNIC=Get-VMNetworkAdapter -VM $vm | Select-Object Name,MacAddress,SwitchName,SwitchId;Guest=$guest}
 }
 $after | ConvertTo-Json -Depth 8 | Set-Content -Encoding utf8 -LiteralPath (Join-Path $evidence 'c2-after.json')
 if($after.Guest.Witness -ne $before.Guest.Witness -or $after.Guest.WitnessTwo -or $after.NICCount -ne 1 -or -not $after.Guest.SecureBoot -or -not $after.Guest.Tpm.TpmReady){throw 'Post-restore verification failed'}
 for($i=0;$i -lt $before.Guest.Services.Count;$i++){if($after.Guest.Services[$i].Name -ne $before.Guest.Services[$i].Name -or $after.Guest.Services[$i].StatusName -ne $before.Guest.Services[$i].Status['Value'] -or $after.Guest.Services[$i].StartTypeName -ne $before.Guest.Services[$i].StartType['Value']){throw 'Service baseline differs'}}
 if($after.HostNIC.Name -ne $before.HostNIC.Name -or $after.HostNIC.MacAddress -ne $before.HostNIC.MacAddress -or $after.HostNIC.SwitchId.ToString() -ne $before.HostNIC.SwitchId){throw 'Host NIC mismatch after restore'}
 if($after.Guest.Network.Mac -ne $before.Guest.Network.Mac -or $after.Guest.Network.IfIndex -ne $before.Guest.Network.IfIndex -or @($after.Guest.Network.Addresses | Where-Object {$_.IPAddress -eq '198.18.20.3' -and $_.PrefixLength -eq 24}).Count -ne 1 -or $after.Guest.Network.DNS.Count -ne 0 -or $after.Guest.Network.DefaultRoutes.Count -ne 0){throw 'Guest NIC/IP/DNS/routes mismatch after restore'}
 foreach($field in 'Computer','DisplayVersion','Build','UBR','SecureBoot') {if($after.Guest.$field -ne $before.Guest.$field){throw "Guest baseline differs: $field"}}
 if($after.Guest.BitLocker.VolumeStatus -ne $before.Guest.BitLocker.VolumeStatus['Value'] -or $after.Guest.BitLocker.ProtectionStatus -ne $before.Guest.BitLocker.ProtectionStatus['Value']){throw 'BitLocker state differs'}
 $incidents=Invoke-Command -Session $session -ArgumentList $id,$credential -ScriptBlock {param($id,$c)Invoke-Command -VMId $id -Credential $c -ScriptBlock {
  $boot=(Get-CimInstance Win32_OperatingSystem).LastBootUpTime
  [pscustomobject]@{Boot=$boot;Errors=@(Get-WinEvent -FilterHashtable @{LogName='System';Level=1,2;StartTime=$boot} -ErrorAction SilentlyContinue | Select-Object TimeCreated,Id,ProviderName,LevelDisplayName)}
 }}
 $incidents | ConvertTo-Json -Depth 6 | Set-Content -Encoding utf8 -LiteralPath (Join-Path $evidence 'c2-postrestore-system.json')
 'ROLLBACK_C2_PASS'
} finally { Remove-PSSession -Session $session }
