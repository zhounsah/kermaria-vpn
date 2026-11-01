# LAB_ONLY : IP de controle uniquement dans les 3 invites KVP nommes.
[CmdletBinding()]
param([Parameter(Mandatory)][ValidateSet('ClientA','ClientB','Server')][string]$Role, [switch]$Apply)
$ErrorActionPreference = 'Stop'
$plan = switch ($Role) {
  'ClientA' { [pscustomobject]@{Name='KVP-P10-NDIS-TEST-01';Id='d581af1b-7270-4374-a5db-fe4f71283374';Credential='KVPLabTest.cred.xml';Addresses=@([pscustomobject]@{Switch='vSwitch-KVP-P10-NDIS-TEST';IP='198.18.10.2'})} }
  'ClientB' { [pscustomobject]@{Name='KVP-P10-CLIENT-B';Id='6ccfd791-95fb-407e-8836-0f16d4f20d7e';Credential='KVPP10ClientB.cred.xml';Addresses=@([pscustomobject]@{Switch='vSwitch-KVP-P10-B';IP='198.18.20.2'})} }
  'Server' { [pscustomobject]@{Name='KVP-P10-SERVER';Id='c31f4734-7a60-4851-8925-a4c70175a0e1';Credential='KVPP10Server.cred.xml';Addresses=@([pscustomobject]@{Switch='vSwitch-KVP-P10-NDIS-TEST';IP='198.18.10.1'},[pscustomobject]@{Switch='vSwitch-KVP-P10-B';IP='198.18.20.1'})} }
}

$state = Invoke-Command -ComputerName 'KERMARIA-SRV-01' -ArgumentList $plan -ScriptBlock {
  param($p)
  if($env:COMPUTERNAME -ne 'KERMARIA-SRV-01'){throw 'Unexpected Hyper-V host'}
  $vm = Get-VM -Id ([guid]$p.Id) -ErrorAction Stop
  if($vm.Name -cne $p.Name -or $vm.State -ne 'Running'){throw 'VM identity or state mismatch'}
  $nics = @(Get-VMNetworkAdapter -VMName $vm.Name -ErrorAction Stop)
  if($nics.Count -ne $p.Addresses.Count){throw 'Unexpected number of guest NICs'}
  foreach($a in $p.Addresses){
    $ports = @($nics | Where-Object {$_.SwitchName -ceq $a.Switch})
    if($ports.Count -ne 1 -or $ports[0].MacAddress -notmatch '^[0-9A-F]{12}$'){throw 'Switch/MAC mismatch'}
    $sw = Get-VMSwitch -Name $a.Switch -ErrorAction Stop
    $expectedId = if($a.Switch -eq 'vSwitch-KVP-P10-NDIS-TEST'){[guid]'b1d46dbf-e293-474a-a455-07abfa885d3d'}else{[guid]'f0e42b40-096d-4807-aa63-e3dc077f5a96'}
    if($sw.SwitchType -ne 'Private' -or $sw.Id -ne $expectedId -or $sw.Name -notin @('vSwitch-KVP-P10-NDIS-TEST','vSwitch-KVP-P10-B')){throw 'Nonprivate or replaced switch'}
    [pscustomobject]@{Switch=$a.Switch;Mac=$ports[0].MacAddress;IP=$a.IP}
  }
} -ErrorAction Stop
if(@($state).Count -ne $plan.Addresses.Count){throw 'Host mapping missing'}
Write-Output ($state | ConvertTo-Json -Compress)
if(-not $Apply){Write-Output 'DRY_RUN_ONLY';return}
$path = Join-Path (Join-Path $env:LOCALAPPDATA 'KermariaVPN') $plan.Credential
if (-not (Test-Path -LiteralPath $path)) { throw ('Missing encrypted guest credentials: ' + $plan.Credential) }
$credential = Import-Clixml -LiteralPath $path
if ($credential -isnot [System.Management.Automation.PSCredential]) { throw 'Invalid guest credential' }
$mapJson = ConvertTo-Json -InputObject @($state) -Depth 4 -Compress
$result = Invoke-Command -ComputerName 'KERMARIA-SRV-01' -ArgumentList $plan.Id,$credential,$mapJson -ScriptBlock {
  param($vmGuid,$creds,$map)
  $vm=Get-VM -Id ([guid]$vmGuid) -ErrorAction Stop
  if($vm.State -ne 'Running'){throw 'Guest stopped before configuration'}
  Invoke-Command -VMId $vm.Id -Credential $creds -ArgumentList $map -ScriptBlock {
    param([string]$json)
    $targets = ConvertFrom-Json -InputObject $json
    if(@($targets).Count -lt 1 -or @($targets).Count -gt 2){throw 'Unexpected guest target count'}
    $os = Get-CimInstance Win32_OperatingSystem
    $machine = Get-CimInstance Win32_ComputerSystem
    $principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
    if(-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'LAB_ONLY needs elevated local administrator token'}
    if($machine.PartOfDomain){throw 'LAB_ONLY refuses domain joined guest'}
    if($os.Caption -notmatch 'Windows (11|Server 2025)'){throw 'Unexpected guest OS'}
    $adapters = @(Get-NetAdapter -ErrorAction Stop)
    $resolved = foreach($t in $targets){
      $ports = @($adapters | Where-Object {($_.MacAddress -replace '-','') -eq $t.Mac})
      if($ports.Count -ne 1){throw ('Guest MAC lookup failed: ' + $t.Mac)}
      $idx=$ports[0].ifIndex
      $ips=@(Get-NetIPAddress -AddressFamily IPv4 -InterfaceIndex $idx -ErrorAction SilentlyContinue)
      if(@($ips|Where-Object {$_.PrefixOrigin -ne 'WellKnown' -and $_.IPAddress -ne $t.IP}).Count -gt 0){throw 'Unexpected existing IPv4'}
      if(@($ips|Where-Object {$_.IPAddress -eq $t.IP -and $_.PrefixLength -ne 24}).Count -gt 0){throw 'Existing IPv4 prefix mismatch'}
      [pscustomobject]@{Adapter=$ports[0].Name;Index=$idx;Ip=$t.IP;Already=@($ips|Where-Object {$_.IPAddress -eq $t.IP}).Count -eq 1}
    }
    if(@(Get-NetRoute -AddressFamily IPv4 -ErrorAction Stop | Where-Object {$_.DestinationPrefix -eq '0.0.0.0/0'}).Count -gt 0){throw 'Default route forbidden'}
    foreach($r in $resolved){
      Set-NetIPInterface -InterfaceIndex $r.Index -AddressFamily IPv4 -Dhcp Disabled -Forwarding Disabled -ErrorAction Stop
      Set-NetIPInterface -InterfaceIndex $r.Index -AddressFamily IPv6 -Forwarding Disabled -ErrorAction Stop
      if(-not $r.Already){New-NetIPAddress -InterfaceIndex $r.Index -IPAddress $r.Ip -PrefixLength 24 -ErrorAction Stop | Out-Null}
    }
    if(@(Get-NetRoute -AddressFamily IPv4 | Where-Object {$_.DestinationPrefix -eq '0.0.0.0/0'}).Count -gt 0){throw 'Gateway appeared after configuration'}
    foreach($r in $resolved){
      $address = @(Get-NetIPAddress -AddressFamily IPv4 -InterfaceIndex $r.Index | Where-Object {$_.IPAddress -eq $r.Ip -and $_.PrefixLength -eq 24})
      if($address.Count -ne 1){throw 'IP verification failed'}
      [pscustomobject]@{VM=$env:COMPUTERNAME;Interface=$r.Adapter;IPAddress=$r.Ip;Prefix=24;Gateway='NONE'}
    }
  } -ErrorAction Stop
} -ErrorAction Stop
Write-Output ($result | ConvertTo-Json -Depth 4)
