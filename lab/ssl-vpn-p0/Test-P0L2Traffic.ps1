[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$EvidenceDirectory,
    [ValidateSet('client-service-connect.json','client-service-status.json')][string]$ConnectionEvidence = 'client-service-connect.json'
)
$ErrorActionPreference = 'Stop'
$guest = Join-Path $PSScriptRoot 'Invoke-P0Guest.ps1'
$connection = Get-Content -LiteralPath (Join-Path $EvidenceDirectory $ConnectionEvidence) -Raw | ConvertFrom-Json -AsHashtable
if ($connection.computer -cne 'KVP-P0-CLIENT' -or $connection.state -cne 'Connected' -or
    ($connection.transport -cne 'tls_tcp' -and $connection.session.Observation.Transport -cne 'tls_tcp')) {
    throw 'Tunnel SSL de qualification non observé par le service Windows.'
}
$suffix = [guid]::NewGuid().ToString('N')
$names = @{Client="KVP-SSL-P0-EchoFromPeer-$suffix"; Peer="KVP-SSL-P0-EchoFromTap-$suffix"}
$client = & $guest -EvidenceDirectory $EvidenceDirectory -Role Client -ArgumentList $names.Client -ScriptBlock {
    param([string]$name)
    $ErrorActionPreference = 'Stop'
    $tap = Get-NetAdapter -Name 'OpenVPN TAP-Windows6'
    if ([guid]$tap.InterfaceGuid -ne [guid]'699625BA-FA19-4967-A855-582999631D22') { throw 'TAP inattendu.' }
    for ($i=0; $i -lt 26; $i++) {
        $lease = @(Get-NetIPAddress -InterfaceIndex $tap.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
            Where-Object { $_.PrefixOrigin -eq 'Dhcp' -and $_.IPAddress -match '^198\.51\.100\.1[0-4][0-9]$' })
        if ($lease.Count -eq 1) { break }
        Start-Sleep -Seconds 2
    }
    if ($lease.Count -ne 1 -or $lease[0].PrefixLength -ne 24) { throw 'Bail DHCP P0 absent du TAP.' }
    $address = $lease[0].IPAddress
    $dns = @(Get-DnsClientServerAddress -InterfaceIndex $tap.InterfaceIndex -AddressFamily IPv4).ServerAddresses
    if ($dns -notcontains '198.51.100.2') { throw 'DNS P0 non observé sur le TAP.' }
    $rule = @{ Name=$name; DisplayName='Kermaria P0 echo from private peer'; InterfaceAlias=$tap.Name
        Direction='Inbound'; Action='Allow'; Protocol='ICMPv4'; IcmpType=8; LocalAddress=$address; RemoteAddress='198.51.100.2' }
    if (Get-NetFirewallRule -Name $rule.Name -ErrorAction SilentlyContinue) { throw 'Règle P0 déjà présente.' }
    $null = New-NetFirewallRule @rule
    [pscustomobject]@{computer=$env:COMPUTERNAME; address=$address; prefixLength=$lease[0].PrefixLength; dns=$dns
        mac=($tap.MacAddress -replace '-'); interfaceIndex=$tap.InterfaceIndex}
}
try {
    $peerRequest = @{ client=$client; ruleName=$names.Peer }
    $fromPeer = & $guest -EvidenceDirectory $EvidenceDirectory -Role Peer -ArgumentList $peerRequest -ScriptBlock {
        param($request)
        $ErrorActionPreference = 'Stop'
        $client = $request.client
        if ($client.address -notmatch '^198\.51\.100\.1[0-4][0-9]$' -or $client.mac -cne '7E8D360DFFD7') { throw 'Client reçu hors banc.' }
        $lan = Get-NetIPAddress -IPAddress '198.51.100.2' -AddressFamily IPv4
        $lease = Get-DhcpServerv4Lease -IPAddress $client.address
        if ($lease.ScopeId.ToString() -cne '198.51.100.0' -or ($lease.ClientId -replace '[-:]') -ine $client.mac) {
            throw 'Bail DHCP non corrélé au TAP.'
        }
        $rule = @{Name=$request.ruleName;DisplayName='Kermaria P0 echo from signed TAP'; InterfaceAlias=$lan.InterfaceAlias
            Direction='Inbound';Action='Allow';Protocol='ICMPv4';IcmpType=8;LocalAddress=$lan.IPAddress;RemoteAddress=$client.address}
        if (Get-NetFirewallRule -Name $rule.Name -ErrorAction SilentlyContinue) { throw 'Règle P0 déjà présente.' }
        $null = New-NetFirewallRule @rule
        $ping = & ping.exe -n 4 -w 1500 $client.address
        $status = $LASTEXITCODE
        [pscustomobject]@{computer=$env:COMPUTERNAME; source=$lan.IPAddress; target=$client.address
            dhcpClient=$lease.ClientId; lease=$lease.AddressState.ToString(); pingExit=$status
            pingReplies=@($ping | Where-Object {$_ -match '(?i)ttl='}).Count}
    }
    $fromClient = & $guest -EvidenceDirectory $EvidenceDirectory -Role Client -ArgumentList $client.address -ScriptBlock {
        param([string]$address)
        $ErrorActionPreference = 'Stop'
        $lookup = Resolve-DnsName 'peer.ssl-p0.test' -Server '198.51.100.2' -DnsOnly -Type A
        $default = Resolve-DnsName 'peer.ssl-p0.test' -DnsOnly -Type A
        $ping = & ping.exe -n 4 -w 1500 '198.51.100.2'
        $status = $LASTEXITCODE
        $tcp = Test-NetConnection -ComputerName '198.51.100.2' -Port 53 -WarningAction SilentlyContinue
        [pscustomobject]@{source=$address; target='198.51.100.2'; dnsAnswer=$lookup.IPAddress; dnsDefault=$default.IPAddress
            pingExit=$status; pingReplies=@($ping | Where-Object {$_ -match '(?i)ttl='}).Count
            tcpPort=53; tcp=$tcp.TcpTestSucceeded; tcpSource=$tcp.SourceAddress.IPAddress}
    }
    $proof = [pscustomobject]@{utc=[DateTimeOffset]::UtcNow.ToString('o'); adapter=$client; peerToClient=$fromPeer; clientToPeer=$fromClient}
    $proof | ConvertTo-Json -Depth 9 | Set-Content -LiteralPath (Join-Path $EvidenceDirectory 'traffic-l2.json') -Encoding utf8
    $proof | ConvertTo-Json -Depth 9
    if ($fromPeer.pingExit -ne 0 -or $fromPeer.pingReplies -lt 1 -or $fromClient.pingExit -ne 0 -or $fromClient.pingReplies -lt 1 -or
        $fromClient.dnsAnswer -ne '198.51.100.2' -or $fromClient.dnsDefault -ne '198.51.100.2' -or -not $fromClient.tcp -or
        $fromClient.tcpSource -ne $client.address) { throw 'Trafic bidirectionnel P0 incomplet.' }
} finally {
    foreach ($role in 'Client','Peer') {
        & $guest -EvidenceDirectory $EvidenceDirectory -Role $role -ArgumentList $names[$role] -ScriptBlock {
            param($name)
            if ($name -notmatch '^KVP-SSL-P0-EchoFrom(?:Tap|Peer)-[a-f0-9]{32}$') { throw 'Règle P0 inattendue.' }
            $rule = Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue
            if ($rule) { $rule | Remove-NetFirewallRule }
        }
    }
}
