$ErrorActionPreference='Stop'
$evidence='lab/evidence/phase10-realdata-trial/c2-vm-native-20261104'
$created=Get-Content -Raw (Join-Path $evidence 'c2-created.json') | ConvertFrom-Json
$b=Import-Clixml (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPP10ClientB.cred.xml')
$s=Import-Clixml (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPP10Server.cred.xml')
$r=Invoke-Command -ComputerName KERMARIA-SRV-01.home.bzh -ArgumentList ([guid]$created.Id),$created.Disk,$b,$s -ScriptBlock {
 param($id,$path,$b,$s)
 $ErrorActionPreference='Stop'
 $vm=Get-VM -Id $id
 if($vm.Name -ne 'KVP-P10D-C2-DISPOSABLE-20261104' -or $vm.State -ne 'Off' -or $vm.Generation -ne 2 -or @(Get-VMNetworkAdapter -VM $vm).Count -ne 0){throw 'Wrong C2 identity/state'}
 if(@(Get-VMHardDiskDrive -VM $vm).Count -ne 1 -or (Get-VMHardDiskDrive -VM $vm).Path -ne $path){throw 'C2 disk mismatch'}
 $sw=Get-VMSwitch -Id 'f0e42b40-096d-4807-aa63-e3dc077f5a96'
 if($sw.Name -ne 'vSwitch-KVP-P10-B' -or $sw.SwitchType -ne 'Private'){throw 'Wrong private switch'}
 $members=@(Get-VM | ForEach-Object {$v=$_; Get-VMNetworkAdapter -VM $v | Where-Object SwitchName -eq $sw.Name | ForEach-Object {[pscustomobject]@{VMId=$v.Id;Name=$v.Name}}})
 if($members.Count -ne 2 -or @($members | Where-Object VMId -eq '6ccfd791-95fb-407e-8836-0f16d4f20d7e').Count -ne 1 -or @($members | Where-Object VMId -eq 'c31f4734-7a60-4851-8925-a4c70175a0e1').Count -ne 1){throw 'Switch membership changed'}
 foreach($x in @(@('6ccfd791-95fb-407e-8836-0f16d4f20d7e',$b),@('c31f4734-7a60-4851-8925-a4c70175a0e1',$s))){
  $used=Invoke-Command -VMId ([guid]$x[0]) -Credential $x[1] -ScriptBlock { @(Get-NetIPAddress -AddressFamily IPv4 | Where-Object IPAddress -eq '198.18.20.3').Count }
  if($used -ne 0){throw 'Target address collision'}
 }
 $relay=Invoke-Command -VMId ([guid]'c31f4734-7a60-4851-8925-a4c70175a0e1') -Credential $s -ScriptBlock {
  [pscustomobject]@{Forwarding=@(Get-NetIPInterface -AddressFamily IPv4 | Where-Object Forwarding -ne Disabled).Count;Nat=@(Get-NetNat -ErrorAction SilentlyContinue).Count;Bridge=@(Get-NetAdapter -IncludeHidden | Where-Object InterfaceDescription -match 'bridge').Count;Reply=Test-Connection 198.18.20.3 -Count 2 -Quiet}
 }
 if($relay.Forwarding -ne 0 -or $relay.Nat -ne 0 -or $relay.Bridge -ne 0 -or $relay.Reply){throw 'Isolation or collision guard failed'}
 Add-VMNetworkAdapter -VM $vm -Name 'KVP-C2-Transport' -SwitchName $sw.Name
 $nic=Get-VMNetworkAdapter -VM $vm
 if(@($nic).Count -ne 1 -or $nic.SwitchId -ne $sw.Id){throw 'C2 NIC attachment mismatch'}
 [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');VMId=$id;Name=$vm.Name;NIC=$nic.Name;Mac=$nic.MacAddress;SwitchName=$sw.Name;SwitchId=$sw.Id;SwitchType=$sw.SwitchType.ToString();RelayForwardingDisabled=$true;ExistingMembers=$members}
}
$r | ConvertTo-Json -Depth 6 | Set-Content -Encoding utf8 (Join-Path $evidence 'c2-attachment.json')
$r | ConvertTo-Json -Depth 6 -Compress
