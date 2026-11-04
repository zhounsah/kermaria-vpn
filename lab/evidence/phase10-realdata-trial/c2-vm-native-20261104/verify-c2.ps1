$ErrorActionPreference='Stop'
$evidence='lab/evidence/phase10-realdata-trial/c2-vm-native-20261104'
$created=Get-Content -Raw -LiteralPath (Join-Path $evidence 'c2-created.json') | ConvertFrom-Json
$credential=Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPC2Disposable.cred.xml')
$hostSession=New-PSSession -ComputerName 'KERMARIA-SRV-01.home.bzh'
try {
 $vmId=[guid]$created.Id
 $diskPath=[string]$created.Disk
 $guard={param($id,$path)
  $vm=Get-VM -Id $id
  if($vm.Name -ne 'KVP-P10D-C2-DISPOSABLE-20261104' -or $vm.Generation -ne 2) {throw 'Wrong VM'}
  $nic=@(Get-VMNetworkAdapter -VM $vm); if($nic.Count -ne 1 -or $nic[0].SwitchId -ne [guid]'f0e42b40-096d-4807-aa63-e3dc077f5a96' -or $nic[0].Name -ne 'KVP-C2-Transport') {throw 'Unexpected NIC or switch'}
  $disks=@(Get-VMHardDiskDrive -VM $vm)
  if($disks.Count -ne 1 -or $disks[0].Path -ne $path) {throw 'Unexpected disk chain'}
  $vm
 }
 $start=Invoke-Command -Session $hostSession -ArgumentList $vmId,$diskPath,$guard.ToString() -ScriptBlock {param($id,$path,$g) $vm=& ([scriptblock]::Create($g)) $id $path;if($vm.State -eq 'Off'){Start-VM -VM $vm}elseif($vm.State -ne 'Running'){throw 'Unexpected C2 state'};[pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');VMId=$vm.Id;Action='start'}}
 $start | ConvertTo-Json -Depth 5 | Set-Content -Encoding utf8 -LiteralPath (Join-Path $evidence 'c2-start.json')
 $ready=$false
 for($i=0;$i -lt 180;$i++) {
  try { $null=Invoke-Command -Session $hostSession -ArgumentList $vmId,$credential -ScriptBlock {param($id,$c) Invoke-Command -VMId $id -Credential $c -ScriptBlock { 'ready' } -ErrorAction Stop} -ErrorAction Stop;$ready=$true;break } catch { Start-Sleep -Seconds 5 }
 }
 if(-not $ready){throw 'Guest PowerShell Direct did not become ready in 15 minutes'}
 $before=Invoke-Command -Session $hostSession -ArgumentList $vmId,$credential,$diskPath,$guard.ToString() -ScriptBlock {param($id,$c,$p,$g)
  $vm=& ([scriptblock]::Create($g)) $id $p
  $mac=(Get-VMNetworkAdapter -VM $vm).MacAddress; $guest=Invoke-Command -VMId $id -Credential $c -ArgumentList $mac -ScriptBlock { param($mac)
   $adapter=@(Get-NetAdapter | Where-Object {($_.MacAddress -replace '[:-]','') -eq $mac})
   if($adapter.Count -ne 1){throw 'C2 guest adapter mismatch'}
   $idx=$adapter[0].ifIndex
   $existing=@(Get-NetIPAddress -AddressFamily IPv4 | Where-Object IPAddress -eq '198.18.20.3'); if($existing.Count -gt 1 -or ($existing.Count -eq 1 -and $existing[0].InterfaceIndex -ne $idx)){throw 'Target IP collision'}
   Set-NetIPInterface -InterfaceIndex $idx -AddressFamily IPv4 -Dhcp Disabled
   if($existing.Count -eq 0){New-NetIPAddress -InterfaceIndex $idx -IPAddress '198.18.20.3' -PrefixLength 24 -AddressFamily IPv4 | Out-Null}
   Set-DnsClientServerAddress -InterfaceIndex $idx -ResetServerAddresses
   $net=[pscustomobject]@{Mac=$adapter[0].MacAddress;IfIndex=$idx;Addresses=@(Get-NetIPAddress -InterfaceIndex $idx -AddressFamily IPv4 | Select-Object IPAddress,PrefixLength);DNS=@((Get-DnsClientServerAddress -InterfaceIndex $idx -AddressFamily IPv4).ServerAddresses);AllRoutes=@(Get-NetRoute -AddressFamily IPv4 | Select-Object DestinationPrefix,NextHop,InterfaceIndex);QualPing=(Test-Connection -ComputerName '198.18.10.3' -Count 1 -Quiet -ErrorAction SilentlyContinue);DefaultRoutes=@(Get-NetRoute -InterfaceIndex $idx -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue)}
   if(@($net.Addresses | Where-Object {$_.IPAddress -eq '198.18.20.3' -and $_.PrefixLength -eq 24}).Count -ne 1 -or $net.DNS.Count -ne 0 -or $net.DefaultRoutes.Count -ne 0){throw 'IP/DNS/route guard failed'}
   $dir='C:\LAB_ONLY\KVP-P10D-C2-ROLLBACK-20261104'
   if(Test-Path -LiteralPath $dir){
    if(-not (Test-Path -LiteralPath (Join-Path $dir 'witness-one.txt')) -or (Get-FileHash -LiteralPath (Join-Path $dir 'witness-one.txt')).Hash -ne '63068F91582DC72F614D29273907FC8A26AB58AF33C3DA55D983CDAA47F6AE1D' -or (Test-Path -LiteralPath (Join-Path $dir 'witness-two.txt'))){throw 'Existing witness guard failed'}
   }else{
    New-Item -ItemType Directory -Path $dir | Out-Null
    [IO.File]::WriteAllText((Join-Path $dir 'witness-one.txt'),'KVP rollback baseline 2026-11-04',[Text.UTF8Encoding]::new($false))
   }
   $ver=Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
   [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');Network=$net;Computer=$env:COMPUTERNAME;DisplayVersion=$ver.DisplayVersion;Build=$ver.CurrentBuildNumber;UBR=$ver.UBR;SecureBoot=Confirm-SecureBootUEFI;Tpm=Get-Tpm | Select-Object TpmPresent,TpmReady;BitLocker=Get-BitLockerVolume -MountPoint C: | Select-Object VolumeStatus,ProtectionStatus;Witness=(Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $dir 'witness-one.txt')).Hash;WitnessTwo=Test-Path -LiteralPath (Join-Path $dir 'witness-two.txt');Services=@(Get-Service -Name RpcSs,EventLog,Winmgmt | Sort-Object Name | Select-Object Name,Status,StartType)}
  }
  [pscustomobject]@{VMId=$vm.Id;Disk=$p;NICCount=@(Get-VMNetworkAdapter -VM $vm).Count;HostNIC=Get-VMNetworkAdapter -VM $vm | Select-Object Name,MacAddress,SwitchName,SwitchId;Guest=$guest}
 }
 $before | ConvertTo-Json -Depth 8 | Set-Content -Encoding utf8 -LiteralPath (Join-Path $evidence 'c2-baseline.json')
 if($before.Guest.WitnessTwo -or -not $before.Guest.SecureBoot -or -not $before.Guest.Tpm.TpmReady){throw 'Baseline guest guard failed'}
 $checkpoint=Invoke-Command -Session $hostSession -ArgumentList $vmId,$diskPath,$guard.ToString() -ScriptBlock {param($id,$p,$g)
  $vm=& ([scriptblock]::Create($g)) $id $p
  Stop-VM -VM $vm -Force
  if((Get-VM -Id $id).State -ne 'Off'){throw 'R did not stop'}
  $name='KVP-C2-PRE-WITNESS-20261104'
  Checkpoint-VM -VM $vm -SnapshotName $name
  $s=@(Get-VMSnapshot -VM (Get-VM -Id $id) | Where-Object Name -eq $name)
  if($s.Count -ne 1 -or $s[0].VMId -ne $id){throw 'Snapshot identity mismatch'}
  [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');VMId=$id;CheckpointId=$s[0].Id;Name=$s[0].Name;CreationTime=$s[0].CreationTime}
 }
 $checkpoint | ConvertTo-Json -Depth 5 | Set-Content -Encoding utf8 -LiteralPath (Join-Path $evidence 'c2-checkpoint.json')
} finally { Remove-PSSession -Session $hostSession }
