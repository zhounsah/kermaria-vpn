[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Client','Peer')][string]$Role,
    [Parameter(Mandatory)][string]$Source,
    [Parameter(Mandatory)][string]$Destination
)
$ErrorActionPreference = 'Stop'
$expected = if ($Role -eq 'Client') { 'KVP-P0-CLONE1' } else { 'KVP-P0-PEER' }
if ($env:COMPUTERNAME -cne $expected) { throw 'Invité différent du rôle demandé.' }
# ComputerName is only an additional guard; a GUID- and switch-verified
# invocation channel is mandatory before running this guest-local probe.
throw 'Sonde inactive : raccordement au canal vérifiant GUID, isolation et identité en attente de coordination Clone.'
function ParseIPv4([string]$Value) {
    $ip = $null
    if (-not [Net.IPAddress]::TryParse($Value, [ref]$ip) -or $ip.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or
        $ip.ToString() -cne $Value -or [Net.IPAddress]::IsLoopback($ip) -or $ip.GetAddressBytes()[0] -in @(0,127) -or
        $ip.GetAddressBytes()[0] -ge 224) { throw 'Adresse IPv4 non admise.' }
    return $ip
}
$src = ParseIPv4 $Source; $dst = ParseIPv4 $Destination
if ($src.Equals($dst)) { throw 'Adresses identiques.' }
$local = @(Get-NetIPAddress -AddressFamily IPv4 -IPAddress $Source -ErrorAction Stop)
if ($local.Count -ne 1 -or $local[0].AddressState -ne 'Preferred') { throw 'Source locale non confirmée.' }
$route = @(Find-NetRoute -RemoteIPAddress $Destination -ErrorAction Stop | Where-Object { $_.DestinationPrefix })
if ($route.Count -ne 1 -or $route[0].InterfaceIndex -ne $local[0].InterfaceIndex) { throw 'Route différente de la source demandée.' }
$started = [DateTimeOffset]::UtcNow.ToString('o')
$lines = @(& ping.exe -4 -n 4 -w 1500 -S $Source $Destination 2>&1)
$exit = $LASTEXITCODE
$replies = @($lines | Where-Object { $_ -match '(?i)\bTTL=' }).Count
[ordered]@{schema='kermaria-l3-traffic-observation-v1';utc=$started;computer=$env:COMPUTERNAME;role=$Role;
    source=$Source;destination=$Destination;interfaceIndex=$local[0].InterfaceIndex;route=$route[0].DestinationPrefix;
    pingExit=$exit;echoReplies=$replies;verdict=if($exit -eq 0 -and $replies -gt 0){'PASS'}else{'FAIL'}} | ConvertTo-Json -Depth 4
if ($exit -ne 0 -or $replies -eq 0) { exit 1 }
