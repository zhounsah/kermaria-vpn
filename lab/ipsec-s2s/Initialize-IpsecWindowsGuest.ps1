[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -cne 'KERMARIA-SRV-01') { throw 'WRONG_HYPERV_HOST' }
$root = 'F:\KermariaVPN\VM\IPSEC-S2S-20261202'
$vm = Get-VM -Id '85e509cf-fc64-42de-92bd-f7aa3da20516'
if ($vm.Name -cne 'KVP-IPSEC-S2S-WINDOWS' -or $vm.State -ne 'Running') { throw 'WRONG_VM' }
$nics = @(Get-VMNetworkAdapter -VM $vm)
if ($nics.Count -ne 2) { throw 'WRONG_NIC_COUNT' }
foreach ($pair in @(@('Transport','KVP-IPSEC-S2S-WAN'),@('LAN','KVP-IPSEC-S2S-LAN-A'))) {
    $nic = @($nics | Where-Object Name -ceq $pair[0])
    if ($nic.Count -ne 1 -or $nic[0].SwitchName -cne $pair[1] -or (Get-VMSwitch -Name $pair[1]).SwitchType -ne 'Private') { throw 'WRONG_SWITCH' }
}
$wanMac = ($nics | Where-Object Name -ceq 'Transport').MacAddress
$lanMac = ($nics | Where-Object Name -ceq 'LAN').MacAddress
$cred = Import-Clixml -LiteralPath (Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KermariaQualification-IPsec-S2S\Server.cred.xml')
$result = Invoke-Command -VMId $vm.Id -Credential $cred -ArgumentList $wanMac,$lanMac -ScriptBlock {
    param($wanMac,$lanMac)
    $ErrorActionPreference = 'Stop'
    $state = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Setup\State').ImageState
    $setup = Get-ItemProperty 'HKLM:\SYSTEM\Setup'
    if ($env:COMPUTERNAME -cne 'KVP-S2S-WIN' -or $state -cne 'IMAGE_STATE_COMPLETE' -or $setup.SystemSetupInProgress -ne 0 -or $setup.OOBEInProgress -ne 0) { throw 'WINDOWS_SETUP_INCOMPLETE' }
    if ((Get-CimInstance Win32_ComputerSystem).PartOfDomain -or -not (Confirm-SecureBootUEFI) -or -not (Get-Tpm).TpmPresent) { throw 'WINDOWS_GUEST_SCOPE_MISMATCH' }
    if (@(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count) { throw 'DEFAULT_ROUTE_PRESENT' }
    function Find-Mac([string]$mac) { @(Get-NetAdapter | Where-Object { ($_.MacAddress -replace '[-:]','') -ceq $mac }) }
    $wan = @(Find-Mac $wanMac); $lan = @(Find-Mac $lanMac)
    if ($wan.Count -ne 1 -or $lan.Count -ne 1 -or $wan[0].ifIndex -eq $lan[0].ifIndex) { throw 'ADAPTER_ID_MISMATCH' }
    $pairs = @(@($wan[0], '198.18.30.1'), @($lan[0], '198.18.31.1'))
    if (Get-NetFirewallRule -Name 'KVP-IPSEC-S2S-*' -ErrorAction SilentlyContinue) { throw 'LAB_FIREWALL_NAME_EXISTS' }
    $previous = @()
    foreach ($pair in $pairs) {
        $adapter = $pair[0]; $address = $pair[1]
        if (@(Get-NetIPAddress -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notlike '169.254.*' }).Count) { throw 'UNEXPECTED_IPV4' }
        $settings = Get-NetIPInterface -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4
        $previous += [pscustomobject]@{ifIndex=$adapter.ifIndex;address=$address;dhcp=$settings.Dhcp;forwarding=$settings.Forwarding}
    }
    try {
        foreach ($entry in $previous) {
            New-NetIPAddress -InterfaceIndex $entry.ifIndex -IPAddress $entry.address -PrefixLength 24 | Out-Null
            Set-NetIPInterface -InterfaceIndex $entry.ifIndex -AddressFamily IPv4 -Forwarding Enabled
        }
        New-NetFirewallRule -Name 'KVP-IPSEC-S2S-IKE' -DisplayName 'KVP IPsec lab IKE' -Direction Inbound -Action Allow -Protocol UDP -LocalPort 500,4500 -RemoteAddress '198.18.30.0/24' | Out-Null
        New-NetFirewallRule -Name 'KVP-IPSEC-S2S-ICMP' -DisplayName 'KVP IPsec lab ICMP' -Direction Inbound -Action Allow -Protocol ICMPv4 -RemoteAddress '198.18.30.0/24','198.18.32.0/24' | Out-Null
    } catch {
        $failure = $_
        foreach ($rule in @('KVP-IPSEC-S2S-IKE','KVP-IPSEC-S2S-ICMP')) { Get-NetFirewallRule -Name $rule -ErrorAction SilentlyContinue | Remove-NetFirewallRule }
        foreach ($entry in $previous) {
            Get-NetIPAddress -InterfaceIndex $entry.ifIndex -IPAddress $entry.address -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false
            Set-NetIPInterface -InterfaceIndex $entry.ifIndex -AddressFamily IPv4 -Forwarding $entry.forwarding -Dhcp $entry.dhcp
        }
        throw $failure
    }
    [pscustomobject]@{computer=$env:COMPUTERNAME;imageState=$state;secureBoot=$true;tpm=$true;interfaces=@(Get-NetIPAddress -AddressFamily IPv4 | Where-Object IPAddress -in @('198.18.30.1','198.18.31.1') | Select-Object InterfaceIndex,IPAddress,PrefixLength);defaultRoutes=@(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count;utc=[datetime]::UtcNow.ToString('o')}
}
$result | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $root 'windows-network.json') -Encoding UTF8
