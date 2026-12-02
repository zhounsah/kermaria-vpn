[CmdletBinding()]
param([Parameter(Mandatory)][string]$EvidenceDirectory)
$ErrorActionPreference = 'Stop'
$guest = Join-Path $PSScriptRoot 'Invoke-P0Guest.ps1'
foreach ($role in @('Server','Peer')) {
    & $guest -Role $role -EvidenceDirectory $EvidenceDirectory -ScriptBlock {
        $peer = $env:COMPUTERNAME -eq 'KVP-P0-PEER'
        if (-not $peer -and $env:COMPUTERNAME -ne 'KVP-P0-SERVER') { throw 'Invité différent.' }
        $ip = if ($peer) { '198.51.100.2' } else { '192.0.2.1' }
        $source = if ($peer) { '198.51.100.1' } else { '192.0.2.2' }
        $interface = Get-NetIPAddress -IPAddress $ip -AddressFamily IPv4 -ErrorAction Stop
        $rule = 'KVP-SSL-P0-BASELINE-ICMP'
        $active = Get-NetFirewallRule -Name $rule -ErrorAction SilentlyContinue
        if ($active) {
            $filter = Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $active
            if ($filter.LocalAddress -ne $ip -or $filter.RemoteAddress -ne $source) {
                throw 'Règle ICMP de banc différente.'
            }
        } else {
            New-NetFirewallRule -Name $rule -DisplayName 'SSL P0 test de référence ICMP' -Direction Inbound -Action Allow `
                -Protocol ICMPv4 -IcmpType 8 -LocalAddress $ip -RemoteAddress $source -InterfaceAlias $interface.InterfaceAlias | Out-Null
        }
    }
}
$results = @(foreach ($role in @('Server','Client')) {
    & $guest -Role $role -EvidenceDirectory $EvidenceDirectory -ScriptBlock {
        $server = $env:COMPUTERNAME -eq 'KVP-P0-SERVER'
        $address = if ($server) { '198.51.100.2' } else { '192.0.2.1' }
        $peerProbe = if ($server) { $null } else {
            & "$env:SystemRoot\system32\ping.exe" -n 1 -w 800 198.51.100.2 | Out-Null
            $LASTEXITCODE -eq 0
        }
        $defaultRoutes = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue)
        $forwarding = @(Get-NetIPInterface -AddressFamily IPv4 |
            Where-Object { $_.ConnectionState -eq 'Connected' -and $_.Forwarding -eq 'Enabled' })
        $reached = [bool](Test-Connection -ComputerName $address -Quiet -Count 2)
        [pscustomobject]@{computer=$env:COMPUTERNAME; positiveAddress=$address; reachable=$reached
            directClientToPeer=$peerProbe; ipv4DefaultRoutes=$defaultRoutes.Count; ipv4Forwarding=$forwarding.Count}
    }
})
$results | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $EvidenceDirectory 'isolation-before-vpn.json') -Encoding utf8
$results | ConvertTo-Json -Depth 4
if ($results.Count -ne 2 -or @($results | Where-Object {
    -not $_.reachable -or $_.directClientToPeer -or $_.ipv4DefaultRoutes -or $_.ipv4Forwarding
}).Count) { throw 'Les contrôles réseau de référence ne concordent pas.' }
