# LAB_ONLY: read-only check of the exact, isolated three-VM control plane.
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
$hostName='KERMARIA-SRV-01'
$expected=@(
  [pscustomobject]@{Vm='KVP-P10-NDIS-TEST-01';Id='d581af1b-7270-4374-a5db-fe4f71283374';Switch='vSwitch-KVP-P10-NDIS-TEST';Mac='00155D00D446';IPv4='198.18.10.2';Peer='198.18.10.1';Cred='KVPLabTest.cred.xml'},
  [pscustomobject]@{Vm='KVP-P10-CLIENT-B';Id='6ccfd791-95fb-407e-8836-0f16d4f20d7e';Switch='vSwitch-KVP-P10-B';Mac='00155D00D449';IPv4='198.18.20.2';Peer='198.18.20.1';Cred='KVPP10ClientB.cred.xml'},
  [pscustomobject]@{Vm='KVP-P10-SERVER';Id='c31f4734-7a60-4851-8925-a4c70175a0e1';Switch='vSwitch-KVP-P10-NDIS-TEST';Mac='00155D00D44A';IPv4='198.18.10.1';Peer='198.18.10.2';Cred='KVPP10Server.cred.xml'},
  [pscustomobject]@{Vm='KVP-P10-SERVER';Id='c31f4734-7a60-4851-8925-a4c70175a0e1';Switch='vSwitch-KVP-P10-B';Mac='00155D00D44B';IPv4='198.18.20.1';Peer='198.18.20.2';Cred='KVPP10Server.cred.xml'}
)
$hostCheck=Invoke-Command -ComputerName $hostName -ScriptBlock {
  $switches=@((Get-VMSwitch -Name 'vSwitch-KVP-P10-NDIS-TEST' -ErrorAction Stop),(Get-VMSwitch -Name 'vSwitch-KVP-P10-B' -ErrorAction Stop))
  $ports=@(Get-VMNetworkAdapter -All|Where-Object {$_.SwitchName -in @('vSwitch-KVP-P10-NDIS-TEST','vSwitch-KVP-P10-B')})
  [pscustomobject]@{Switches=@($switches|Select-Object Name,Id,SwitchType);Ports=@($ports|Select-Object VMName,SwitchName,MacAddress);ManagementPorts=@(Get-VMNetworkAdapter -ManagementOS |Where-Object {$_.SwitchName -in @('vSwitch-KVP-P10-NDIS-TEST','vSwitch-KVP-P10-B')}).Count}
} -ErrorAction Stop
if(@($hostCheck.Switches).Count -ne 2 -or @($hostCheck.Ports).Count -ne 4 -or $hostCheck.ManagementPorts -ne 0){throw 'Unexpected hypervisor private topology'}
foreach($sw in $hostCheck.Switches){
  $expectedId=if($sw.Name -eq 'vSwitch-KVP-P10-NDIS-TEST'){'b1d46dbf-e293-474a-a455-07abfa885d3d'}elseif($sw.Name -eq 'vSwitch-KVP-P10-B'){'f0e42b40-096d-4807-aa63-e3dc077f5a96'}else{throw 'Unrecognized switch'}
  if([string]$sw.SwitchType.Value -ne 'Private' -or [string]$sw.Id -ne $expectedId){throw 'Private vSwitch replaced or exposed'}
}
foreach($e in $expected){
  $port=@($hostCheck.Ports|Where-Object {$_.VMName -eq $e.Vm -and $_.SwitchName -eq $e.Switch -and $_.MacAddress -eq $e.Mac})
  if($port.Count -ne 1){throw ('Unexpected host attachment: '+$e.Vm+'/'+$e.Switch)}
}
Write-Output 'HOST_PRIVATE_TOPOLOGY_PASS'
$root=Join-Path $env:LOCALAPPDATA 'KermariaVPN'
$results=@()
foreach($e in $expected){
  $credPath=Join-Path $root $e.Cred
  if(-not(Test-Path -LiteralPath $credPath)){throw ('Missing guest credential file: '+$e.Cred)}
  $cred=Import-Clixml -LiteralPath $credPath -ErrorAction Stop
  $response=Invoke-Command -ComputerName $hostName -ArgumentList $e.Id,$cred,$e.Mac,$e.IPv4,$e.Peer -ScriptBlock {
    param($vmId,$credential,$mac,$ip,$peer)
    $vm=Get-VM -Id ([guid]$vmId) -ErrorAction Stop
    if($vm.State -ne 'Running'){throw 'Lab VM is not running'}
    Invoke-Command -VMId $vm.Id -Credential $credential -ArgumentList $mac,$ip,$peer -ScriptBlock {
      param($mac,$ip,$peer)
      $nic=@(Get-NetAdapter -ErrorAction Stop|Where-Object {($_.MacAddress -replace '-','') -eq $mac})
      if($nic.Count -ne 1){throw 'Guest NIC MAC mismatch'}
      $ips=@(Get-NetIPAddress -InterfaceIndex $nic[0].ifIndex -AddressFamily IPv4 -ErrorAction Stop)
      $configured=@($ips|Where-Object {$_.IPAddress -eq $ip -and $_.PrefixLength -eq 24}).Count -eq 1
      $forward=(Get-NetIPInterface -InterfaceIndex $nic[0].ifIndex -AddressFamily IPv4).Forwarding.ToString() -eq 'Disabled'
      $defaults=@(Get-NetRoute -AddressFamily IPv4 -ErrorAction Stop|Where-Object {$_.DestinationPrefix -eq '0.0.0.0/0'}).Count
      $domain=(Get-CimInstance Win32_ComputerSystem).PartOfDomain
      $ping=if($configured){[bool](Test-Connection -ComputerName $peer -Count 2 -Quiet -ErrorAction SilentlyContinue)}else{$false}
      [pscustomobject]@{Name=$env:COMPUTERNAME;IpExpected=$ip;IpConfigured=$configured;ForwardingDisabled=$forward;DefaultRouteCount=$defaults;DomainMember=$domain;Peer=$peer;PingPeer=$ping;Ipv4OnNic=@($ips|Select-Object IPAddress,PrefixLength)}
    } -ErrorAction Stop
  } -ErrorAction Stop
  $results+= [pscustomobject]@{VM=$e.Vm;Switch=$e.Switch;Guest=$response.Name;TargetIP=$e.IPv4;IPConfigured=[bool]$response.IpConfigured;ForwardingDisabled=[bool]$response.ForwardingDisabled;DefaultRouteCount=[int]$response.DefaultRouteCount;DomainMember=[bool]$response.DomainMember;PingPeer=[bool]$response.PingPeer}
}
$pending=@($results|Where-Object {-not $_.IPConfigured -or -not $_.PingPeer})
$invalid=@($results|Where-Object {-not $_.ForwardingDisabled -or $_.DefaultRouteCount -ne 0 -or $_.DomainMember})
$status=if($invalid.Count){'UNSAFE'}elseif($pending.Count){'INCOMPLETE'}else{'CONTROL_PLANE_OK'}
[pscustomobject]@{Mode='LAB_ONLY_READ_ONLY';CheckedUtc=[DateTime]::UtcNow.ToString('o');Host='KERMARIA-SRV-01';Switches='PRIVATE_VERIFIED';PortCount=4;Status=$status;ReadyForControlNetwork=($status -eq 'CONTROL_PLANE_OK');WindowsVpnTunnelProven=$false;Details=$results}|ConvertTo-Json -Depth 5
if($status -ne 'CONTROL_PLANE_OK'){exit 2}
