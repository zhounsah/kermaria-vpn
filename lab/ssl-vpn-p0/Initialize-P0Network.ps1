[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Server','Client','Peer')][string]$Role,
    [Parameter(Mandatory)][string]$EvidenceDirectory
)
$ErrorActionPreference = 'Stop'
$receipt = Get-Content -LiteralPath (Join-Path $EvidenceDirectory "vm-created-$Role.json") -Raw | ConvertFrom-Json
$baseline = Get-Content -LiteralPath (Join-Path $EvidenceDirectory "baseline-$Role.json") -Raw | ConvertFrom-Json
if ($baseline.checkpoint.vmId -ne $receipt.id -or $baseline.checkpoint.checkpoint -cne 'SSL-P0-WINDOWS-CLEAN') {
    throw 'Checkpoint du Windows propre non attesté.'
}
$plan = @{
    Server = @{ Transport = '192.0.2.1'; LAN = '198.51.100.1' }
    Client = @{ Transport = '192.0.2.2' }
    Peer = @{ LAN = '198.51.100.2' }
}
$bindings = @(foreach ($adapter in $receipt.networkAdapters) {
    $ip = $plan[$Role][$adapter.Name]
    if (-not $ip -or $adapter.MacAddress -notmatch '^[0-9A-Fa-f]{12}$' -or
        $adapter.MacAddress -eq '000000000000') { throw 'Adresse ou MAC privée non attestée.' }
    @{ name = $adapter.Name; ip = $ip; mac = $adapter.MacAddress }
})
$request = @{ bindings = $bindings }
$result = & (Join-Path $PSScriptRoot 'Invoke-P0Guest.ps1') -Role $Role -EvidenceDirectory $EvidenceDirectory -ArgumentList $request -ScriptBlock {
    param($request)
    foreach ($binding in $request.bindings) {
        $adapters = @(Get-NetAdapter | Where-Object { ($_.MacAddress -replace '[-:]','') -eq $binding.mac })
        if ($adapters.Count -ne 1) { throw 'MAC du banc ambiguë ou absente dans Windows.' }
        $nic = $adapters[0]
        if ($nic.Status -ne 'Up') { throw 'Interface de banc indisponible.' }
        $addresses = @(Get-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue)
        if (@($addresses | Where-Object { $_.PrefixOrigin -eq 'Manual' -and $_.IPAddress -ne $binding.ip }).Count) {
            throw 'Adresse statique différente déjà présente sur cette interface.'
        }
        if (@(Get-NetRoute -InterfaceIndex $nic.ifIndex -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count) {
            throw 'Passerelle connectée sur un segment de banc privé.'
        }
        Set-NetIPInterface -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -Dhcp Disabled -Forwarding Disabled
        if ($binding.ip -notin $addresses.IPAddress) {
            New-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress $binding.ip -PrefixLength 24 | Out-Null
        }
        $address = Get-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress $binding.ip
        if ($address.PrefixLength -ne 24) { throw 'Préfixe de banc différent.' }
        [pscustomobject]@{computer = $env:COMPUTERNAME; segment = $binding.name; mac = $binding.mac
            alias = $nic.Name; index = $nic.ifIndex; ipv4 = $address.IPAddress; prefix = $address.PrefixLength}
    }
}
$result | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $EvidenceDirectory "network-$Role.json") -Encoding utf8
$result
