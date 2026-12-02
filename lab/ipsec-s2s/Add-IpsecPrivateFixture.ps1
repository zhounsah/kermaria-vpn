[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -cne 'KERMARIA-SRV-01') { throw 'WRONG_HYPERV_HOST' }
$root = 'F:\KermariaVPN\VM\IPSEC-S2S-20261202'
$vm = Get-VM -Id '85e509cf-fc64-42de-92bd-f7aa3da20516'
$peer = Get-VM -Id 'decccc50-034d-4743-a326-43788b270638'
if ($vm.Name -cne 'KVP-IPSEC-S2S-WINDOWS' -or $peer.Name -cne 'KVP-IPSEC-S2S-LINUX' -or $vm.State -ne 'Running' -or $peer.State -ne 'Running') { throw 'VM_SCOPE_MISMATCH' }
foreach ($machine in @($vm,$peer)) {
    $adapters = @(Get-VMNetworkAdapter -VM $machine)
    if ($adapters.Count -ne 2 -or @($adapters | Where-Object { (Get-VMSwitch -Id $_.SwitchId).SwitchType -ne 'Private' -or $_.SwitchName -notin @('KVP-IPSEC-S2S-WAN','KVP-IPSEC-S2S-LAN-A','KVP-IPSEC-S2S-LAN-B') }).Count) { throw 'NETWORK_SCOPE_MISMATCH' }
}
$credential = Import-Clixml -LiteralPath (Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KermariaQualification-IPsec-S2S\Server.cred.xml')
$result = Invoke-Command -VMId $vm.Id -Credential $credential -ScriptBlock {
    $ErrorActionPreference='Stop'
    if ($env:COMPUTERNAME -cne 'KVP-S2S-WIN' -or @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count) { throw 'GUEST_SCOPE_MISMATCH' }
    $wan = @(Get-NetIPAddress -AddressFamily IPv4 -IPAddress '198.18.30.1')
    $lan = @(Get-NetIPAddress -AddressFamily IPv4 -IPAddress '198.18.31.1')
    if ($wan.Count -ne 1 -or $lan.Count -ne 1 -or @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -like '10.245.*' }).Count) { throw 'FIXTURE_ADDRESS_EXISTS' }
    if (Get-NetFirewallRule -Name 'KVP-IPSEC-S2S-PRIVATE-*' -ErrorAction SilentlyContinue) { throw 'FIXTURE_RULE_EXISTS' }
    $path='C:\KVP-IPSEC-S2S-LAB'; $ssh=(Get-Command ssh.exe -ErrorAction Stop).Source
    $opts=@('-F','NUL','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o',"UserKnownHostsFile=$path\known_hosts",'-o','ConnectTimeout=8','-i',"$path\client_ed25519")
    $command='set -eu; if ip -4 route show default | grep -q .; then exit 90; fi; if ip -4 addr show | grep -q 10.245.; then exit 91; fi; sudo ip addr add 10.245.30.2/24 dev wan0; sudo ip addr add 10.245.32.1/24 dev lan0; sudo sysctl -w net.ipv4.ip_forward=1; ip -br -4 addr; ip -4 route'
    $ErrorActionPreference='Continue'; $lines=& $ssh @opts 'kvptest@198.18.30.2' $command 2>&1; $exitCode=$LASTEXITCODE; $ErrorActionPreference='Stop'
    if ($exitCode -ne 0) { throw ('PEER_FIXTURE_FAILED: '+(($lines|ForEach-Object {$_.ToString()}) -join ' ')) }
    New-NetIPAddress -InterfaceIndex $wan[0].InterfaceIndex -IPAddress '10.245.30.1' -PrefixLength 24 | Out-Null
    New-NetIPAddress -InterfaceIndex $lan[0].InterfaceIndex -IPAddress '10.245.31.1' -PrefixLength 24 | Out-Null
    New-NetFirewallRule -Name 'KVP-IPSEC-S2S-PRIVATE-IKE' -DisplayName 'KVP IPsec lab private IKE' -Direction Inbound -Action Allow -Protocol UDP -LocalPort 500,4500 -RemoteAddress '10.245.30.0/24' | Out-Null
    New-NetFirewallRule -Name 'KVP-IPSEC-S2S-PRIVATE-ICMP' -DisplayName 'KVP IPsec lab private ICMP' -Direction Inbound -Action Allow -Protocol ICMPv4 -RemoteAddress '10.245.30.0/24','10.245.32.0/24' | Out-Null
    [pscustomobject]@{peer=@($lines|ForEach-Object {$_.ToString()});windows=@(Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -in @('10.245.30.1','10.245.31.1') } | Select-Object InterfaceIndex,IPAddress,PrefixLength);defaultRoutes=@(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count;utc=[datetime]::UtcNow.ToString('o')}
}
$result | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $root 'private-fixture-network.json') -Encoding UTF8
