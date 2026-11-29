<#
.SYNOPSIS
    Collects local, read-only observations for a native L2TP/IPsec cutover.
.PARAMETER ReservedIPv4
    Optional canonical RFC 1918 IPv4 address already approved for evaluation.
.PARAMETER SslVpnTcpPorts
    Optional TCP listener ports whose current owners must be preserved.
.NOTES
    Observations are a snapshot. They do not reserve ports or prove a VPN works.
#>
[CmdletBinding()]
param(
    [string] $ReservedIPv4,

    [ValidateRange(1, 65535)]
    [int[]] $SslVpnTcpPorts = @()
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$address = $null
if ($PSBoundParameters.ContainsKey('ReservedIPv4')) {
    $parsed = $null
    if (-not [System.Net.IPAddress]::TryParse($ReservedIPv4, [ref] $parsed) -or
        $parsed.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) {
        throw 'ReservedIPv4 must be a canonical RFC 1918 IPv4 address.'
    }
    $bytes = $parsed.GetAddressBytes()
    if ($parsed.ToString() -cne $ReservedIPv4 -or
        -not ($bytes[0] -eq 10 -or
              ($bytes[0] -eq 172 -and $bytes[1] -ge 16 -and $bytes[1] -le 31) -or
              ($bytes[0] -eq 192 -and $bytes[1] -eq 168))) {
        throw 'ReservedIPv4 must be a canonical RFC 1918 IPv4 address.'
    }
    $address = $parsed.ToString()
}

$udpPorts = @(500, 4500, 1701)
$tcpPorts = @($SslVpnTcpPorts | Sort-Object -Unique)
$problems = [System.Collections.Generic.List[string]]::new()

$ipQueryOk = $false
$addresses = @()
if ($null -ne $address) {
    try {
        $addresses = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop |
            Where-Object { $_.IPAddress -eq $address } |
            Select-Object IPAddress, InterfaceIndex, InterfaceAlias, AddressState, PrefixOrigin)
        $ipQueryOk = $true
    }
    catch {
        $problems.Add('IPv4 assignment could not be inspected.')
    }
}

$udpQueryOk = $false
$udp = @()
try {
    $udp = @(Get-NetUDPEndpoint -ErrorAction Stop |
        Where-Object { $_.LocalPort -in $udpPorts })
    $udpQueryOk = $true
}
catch {
    $problems.Add('UDP listeners could not be inspected.')
}

$tcpQueryOk = $false
$tcp = @()
if ($tcpPorts.Count -gt 0) {
    try {
        $tcp = @(Get-NetTCPConnection -ErrorAction Stop |
            Where-Object { $_.State -eq 'Listen' -and $_.LocalPort -in $tcpPorts })
        $tcpQueryOk = $true
    }
    catch {
        $problems.Add('TCP listeners could not be inspected.')
    }
}

$serviceQueryOk = $false
$services = @()
$allServices = @()
try {
    $allServices = @(Get-CimInstance -ClassName Win32_Service -ErrorAction Stop |
        Select-Object Name, DisplayName, State, StartMode, ProcessId)
    $listenerPids = @($udp | ForEach-Object { $_.OwningProcess }) + @($tcp | ForEach-Object { $_.OwningProcess })
    $services = @($allServices |
        Where-Object {
            $_.Name -in @('RemoteAccess', 'IKEEXT', 'PolicyAgent', 'BFE', 'KermariaVpnNativeGateway') -or
            $_.Name -match '(?i)strongswan|charon|kermaria' -or
            ($_.ProcessId -ne 0 -and $_.ProcessId -in $listenerPids)
        })
    $serviceQueryOk = $true
}
catch {
    $problems.Add('Windows services could not be inspected.')
}

function Get-OwnerName {
    param([uint32] $ProcessId)
    try {
        return (Get-Process -Id $ProcessId -ErrorAction Stop).ProcessName
    }
    catch {
        return $null
    }
}

$udpObservations = @($udp | ForEach-Object {
    $local = $_.LocalAddress
    $ownerProcessId = $_.OwningProcess
    $localIp = $null
    $isMappedMatch = $false
    if ($null -ne $address -and [System.Net.IPAddress]::TryParse($local, [ref] $localIp) -and
        $localIp.IsIPv4MappedToIPv6) {
        $isMappedMatch = $localIp.MapToIPv4().ToString() -eq $address
    }
    $scope = 'OtherAddress'
    if ($local -eq '0.0.0.0') { $scope = 'IPv4Wildcard' }
    elseif ($local -eq '::') { $scope = 'IPv6WildcardUnknownIPv4Scope' }
    elseif ($null -ne $address -and ($local -eq $address -or $isMappedMatch)) {
        $scope = 'ExactIPv4'
    }
    [pscustomobject]@{
        Port = [int] $_.LocalPort
        LocalAddress = $local
        Scope = $scope
        ProcessId = [uint32] $_.OwningProcess
        ProcessName = Get-OwnerName -ProcessId $_.OwningProcess
        ServiceNames = @($allServices | Where-Object { $_.ProcessId -ne 0 -and $_.ProcessId -eq $ownerProcessId } | Select-Object -ExpandProperty Name)
    }
} | Sort-Object Port, LocalAddress, ProcessId)

$tcpObservations = @($tcp | ForEach-Object {
    [pscustomobject]@{
        Port = [int] $_.LocalPort
        LocalAddress = $_.LocalAddress
        ProcessId = [uint32] $_.OwningProcess
        ProcessName = Get-OwnerName -ProcessId $_.OwningProcess
    }
} | Sort-Object Port, LocalAddress, ProcessId)

$ipStatus = if ($null -eq $address) { 'NotSupplied' }
    elseif (-not $ipQueryOk) { 'Unknown' }
    elseif ($addresses.Count -eq 0) { 'Unassigned' }
    else { 'Assigned' }

$ports = @($udpPorts | ForEach-Object {
    $port = $_
    $owners = @($udpObservations | Where-Object { $_.Port -eq $port })
    $definite = @($owners | Where-Object { $_.Scope -in @('ExactIPv4', 'IPv4Wildcard') })
    $possible = @($owners | Where-Object { $_.Scope -eq 'IPv6WildcardUnknownIPv4Scope' })
    $status = if (-not $udpQueryOk) { 'Unknown' }
        elseif ($null -eq $address -and @($owners | Where-Object Scope -eq 'IPv4Wildcard').Count -gt 0) { 'IPv4WildcardOccupied' }
        elseif ($null -eq $address -and $possible.Count -gt 0) { 'IPv6WildcardUnknownIPv4Scope' }
        elseif ($null -eq $address) { 'AddressNotSupplied' }
        elseif ($definite.Count -gt 0) { 'Collision' }
        elseif ($possible.Count -gt 0) { 'PossibleCollision' }
        else { 'NoCollisionObserved' }
    [pscustomobject]@{ Port = $port; Status = $status; Owners = $owners }
})

$tcpChecks = @($tcpPorts | ForEach-Object {
    $port = $_
    $owners = @($tcpObservations | Where-Object { $_.Port -eq $port })
    $status = if (-not $tcpQueryOk) { 'Unknown' }
        elseif ($owners.Count -eq 0) { 'NotObserved' }
        else { 'Observed' }
    [pscustomobject]@{ Port = $port; Status = $status; Owners = $owners }
})

$blockers = [System.Collections.Generic.List[string]]::new()
if ($ipStatus -eq 'NotSupplied') { $blockers.Add('An operator-approved private IPv4 address is required.') }
if ($ipStatus -eq 'Unassigned') { $blockers.Add('Reserved IPv4 address is not assigned locally.') }
if ($ipStatus -eq 'Assigned' -and ($addresses.Count -ne 1 -or $addresses[0].AddressState.ToString() -ne 'Preferred')) {
    $blockers.Add('Exactly one Preferred assignment is required for the reserved IPv4 address.')
}
if (@($ports | Where-Object Status -eq 'Collision').Count -gt 0) {
    $blockers.Add('A UDP listener occupies the selected IPv4 address or its wildcard.')
}
if (@($udpObservations | Where-Object { $_.Port -in @(500, 4500) -and $_.Scope -eq 'IPv4Wildcard' }).Count -gt 0) {
    $blockers.Add('A wildcard IPv4 listener occupies an IKE/IPsec port and must be accounted for in coexistence.')
}
if (@($udpObservations | Where-Object Scope -eq 'IPv6WildcardUnknownIPv4Scope').Count -gt 0) {
    $blockers.Add('The IPv4 coverage of a wildcard IPv6 VPN socket has not been established.')
}
if (@($tcpChecks | Where-Object Status -eq 'NotObserved').Count -gt 0) {
    $blockers.Add('An expected SSL-VPN TCP listener is missing from the baseline.')
}
$remoteAccess = @($allServices | Where-Object Name -eq 'RemoteAccess')
$remoteAccessStatus = if (-not $serviceQueryOk) { 'Unknown' }
    elseif ($remoteAccess.Count -eq 0) { 'NotInstalled' }
    elseif ($remoteAccess[0].State -eq 'Stopped') { 'Stopped' }
    else { 'Active' }
if ($remoteAccessStatus -eq 'Active') { $blockers.Add('The RemoteAccess service is active.') }

$readiness = if ($blockers.Count -gt 0) {
    'Blocked'
} else {
    'Undetermined'
}

[pscustomobject]@{
    TimestampUtc = [DateTime]::UtcNow
    ReservedIPv4 = [pscustomobject]@{ Address = $address; Status = $ipStatus; Assignments = $addresses }
    UdpListeners = $ports
    SslVpnTcpListeners = [pscustomobject]@{
        Status = if ($tcpPorts.Count -eq 0) { 'NotSupplied' } elseif ($tcpQueryOk) { 'Observed' } else { 'Unknown' }
        Ports = $tcpChecks
    }
    Services = [pscustomobject]@{ Status = if ($serviceQueryOk) { 'Observed' } else { 'Unknown' }; Items = $services }
    RemoteAccessStatus = $remoteAccessStatus
    CutoverReadiness = $readiness
    CutoverBlockers = @($blockers.ToArray())
    ReadinessNote = 'Local observations only. Ownership, coexistence, configuration and VPN operation require separate confirmation.'
    InspectionProblems = @($problems.ToArray())
}
