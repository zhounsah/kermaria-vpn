[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
if($env:COMPUTERNAME -cne 'KERMARIA-SRV-01'){throw 'WRONG_HYPERV_HOST'}
$root='F:\KermariaVPN\VM\IPSEC-S2S-20261202'
$out=Join-Path $root 'windows-linux-network-preflight-157-v3.json'
if(Test-Path -LiteralPath $out){throw 'RECEIPT_EXISTS'}
$vm=Get-VM -Id '85e509cf-fc64-42de-92bd-f7aa3da20516';$peer=Get-VM -Id 'decccc50-034d-4743-a326-43788b270638'
if($vm.Name -cne 'KVP-IPSEC-S2S-WINDOWS' -or $peer.Name -cne 'KVP-IPSEC-S2S-LINUX' -or $vm.State -ne 'Running' -or $peer.State -ne 'Running'){throw 'VM_SCOPE_MISMATCH'}
$adapters=@(Get-VMNetworkAdapter -VM $vm)
if($adapters.Count -ne 2 -or @($adapters|Where-Object {$_.SwitchName -notin @('KVP-IPSEC-S2S-WAN','KVP-IPSEC-S2S-LAN-A') -or (Get-VMSwitch -Id $_.SwitchId).SwitchType -ne 'Private'}).Count){throw 'NETWORK_SCOPE_MISMATCH'}
$vault=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KermariaQualification-IPsec-S2S'
$guest=Import-Clixml -LiteralPath (Join-Path $vault 'Server.cred.xml')
$result=Invoke-Command -VMId $vm.Id -Credential $guest -ScriptBlock {
    $ErrorActionPreference='Stop'
    if($env:COMPUTERNAME -cne 'KVP-S2S-WIN' -or (Get-CimInstance Win32_ComputerSystem).PartOfDomain -or -not (Confirm-SecureBootUEFI) -or @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count){throw 'GUEST_SCOPE_MISMATCH'}
    $ips=@(Get-NetIPAddress -AddressFamily IPv4|Where-Object {$_.IPAddress -in @('10.245.30.1','10.245.31.1','198.18.30.1')}|Select-Object InterfaceAlias,InterfaceIndex,IPAddress,PrefixLength)
    $indexes=@($ips|Select-Object -ExpandProperty InterfaceIndex -Unique)
    $ifaces=@(Get-NetIPInterface -AddressFamily IPv4|Where-Object {$_.InterfaceIndex -in $indexes}|Select-Object InterfaceAlias,InterfaceIndex,Forwarding)
    $base='C:\KVP-IPSEC-S2S-LAB';$key=Join-Path $base 'client_ed25519';$known=Join-Path $base 'known_hosts'
    $ssh=(Get-Command ssh.exe -ErrorAction Stop).Source
    $cmd='set -eu; hostname; ip -br -4 addr; ip -4 route; sysctl net.ipv4.ip_forward; sudo swanctl --list-sas; sudo swanctl --list-conns'
    $savedPreference=$ErrorActionPreference;$ErrorActionPreference='Continue'
    try {$lines=@(& $ssh -F NUL -o BatchMode=yes -o StrictHostKeyChecking=yes -o "UserKnownHostsFile=$known" -o ConnectTimeout=8 -i $key 'kvptest@198.18.30.2' $cmd 2>&1);$code=$LASTEXITCODE} finally {$ErrorActionPreference=$savedPreference}
    [pscustomobject]@{computer=$env:COMPUTERNAME;addresses=$ips;interfaces=$ifaces;peerSshExit=$code;peerObservation=@($lines|ForEach-Object {$_.ToString()});utc=[datetime]::UtcNow.ToString('o')}
}
$result|ConvertTo-Json -Depth 6|Set-Content -LiteralPath $out -Encoding UTF8
if($result.peerSshExit -ne 0){throw 'PEER_OBSERVATION_FAILED'}
