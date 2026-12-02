[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
if($env:COMPUTERNAME -cne 'KERMARIA-SRV-01'){throw 'WRONG_HYPERV_HOST'}
$root='F:\KermariaVPN\VM\IPSEC-S2S-20261202';$out=Join-Path $root 'windows-custom-ike-firewall-157.json'
if(Test-Path -LiteralPath $out){throw 'RECEIPT_EXISTS'}
$draft=Get-Content -Raw -LiteralPath (Join-Path $root 'windows-custom-port-draft-157.json')|ConvertFrom-Json
if($draft.tunnelId -cne 'ipsec-lab-port-tunnel' -or $draft.localIkePort -ne 55424 -or $draft.localNatTPort -ne 55425 -or $draft.configurationSha256 -notmatch '^[a-f0-9]{64}$'){throw 'DRAFT_SCOPE_MISMATCH'}
$vm=Get-VM -Id '85e509cf-fc64-42de-92bd-f7aa3da20516'
if($vm.Name -cne 'KVP-IPSEC-S2S-WINDOWS' -or $vm.State -ne 'Running'){throw 'VM_SCOPE_MISMATCH'}
$a=@(Get-VMNetworkAdapter -VM $vm)
if($a.Count -ne 2 -or @($a|Where-Object {$_.SwitchName -notin @('KVP-IPSEC-S2S-WAN','KVP-IPSEC-S2S-LAN-A') -or (Get-VMSwitch -Id $_.SwitchId).SwitchType -ne 'Private'}).Count){throw 'NETWORK_SCOPE_MISMATCH'}
$vault=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KermariaQualification-IPsec-S2S';$guest=Import-Clixml -LiteralPath (Join-Path $vault 'Server.cred.xml')
$result=Invoke-Command -VMId $vm.Id -Credential $guest -ScriptBlock {
    $ErrorActionPreference='Stop'
    if($env:COMPUTERNAME -cne 'KVP-S2S-WIN' -or (Get-CimInstance Win32_ComputerSystem).PartOfDomain -or -not (Confirm-SecureBootUEFI) -or @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count){throw 'GUEST_SCOPE_MISMATCH'}
    $ip=@(Get-NetIPAddress -AddressFamily IPv4 -IPAddress '10.245.30.1');if($ip.Count -ne 1){throw 'PRIVATE_WAN_MISSING'}
    $iface=Get-NetAdapter -InterfaceIndex $ip[0].InterfaceIndex
    $name='KVP-IPSEC-S2S-PRIVATE-IKE-CUSTOM'
    if(Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue){throw 'RULE_EXISTS'}
    $rule=New-NetFirewallRule -Name $name -DisplayName 'KVP IPsec isolated lab custom IKE' -Direction Inbound -Action Allow -Protocol UDP -LocalAddress '10.245.30.1' -RemoteAddress '10.245.30.2' -LocalPort 55424,55425 -InterfaceAlias $iface.Name -Profile Any
    $port=$rule|Get-NetFirewallPortFilter;$address=$rule|Get-NetFirewallAddressFilter;$interface=$rule|Get-NetFirewallInterfaceFilter
    [pscustomobject]@{computer=$env:COMPUTERNAME;name=$name;enabled=$rule.Enabled.ToString();direction=$rule.Direction.ToString();action=$rule.Action.ToString();protocol=$port.Protocol;localPorts=@($port.LocalPort);localAddresses=@($address.LocalAddress);remoteAddresses=@($address.RemoteAddress);interfaceAliases=@($interface.InterfaceAlias);expectedInterface=$iface.Name;utc=[datetime]::UtcNow.ToString('o')}
}
$result|ConvertTo-Json -Depth 5|Set-Content -LiteralPath $out -Encoding UTF8
if($result.enabled -cne 'True' -or $result.direction -cne 'Inbound' -or $result.action -cne 'Allow' -or $result.protocol -cne 'UDP' -or @($result.localPorts).Count -ne 2 -or @($result.localPorts|Where-Object {$_ -notin @('55424','55425')}).Count -or @($result.localAddresses).Count -ne 1 -or $result.localAddresses[0] -cne '10.245.30.1' -or @($result.remoteAddresses).Count -ne 1 -or $result.remoteAddresses[0] -cne '10.245.30.2' -or @($result.interfaceAliases).Count -ne 1 -or $result.interfaceAliases[0] -cne $result.expectedInterface){throw 'RULE_SCOPE_UNCONFIRMED'}
