[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Baseline','Active','Closed','Compare')][string]$Phase,
    [Parameter(Mandatory)][guid]$RunId,
    [Parameter(Mandatory)][string]$OutputPath,
    [string]$HostPipe,
    [string]$StateRoot,
    [string]$AdapterName,
    [string]$LibraryPath,
    [ValidatePattern('^[0-9a-fA-F]{64}$')][string]$LibrarySha256,
    [string]$LocalIp,
    [string]$PeerIp,
    [ValidateRange(1,120)][int]$SampleSeconds = 10,
    [string]$ActiveReceipt,
    [string]$BaselineReceipt,
    [string]$ClosedReceipt
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Fail([string]$Code) { throw [System.InvalidOperationException]::new($Code) }
function Hash-Bytes([byte[]]$Value) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash($Value)).Replace('-','')) }
    finally { $sha.Dispose() }
}
function Hash-Text([string]$Value) { return Hash-Bytes ([Text.Encoding]::UTF8.GetBytes($Value)) }
function Hash-InterfaceId([string]$Value) {
    $id = [guid]$Value
    if ($id -eq [guid]::Empty) { Fail 'interface_id_invalid' }
    return Hash-Text ($id.ToString('D').ToUpperInvariant())
}
function Read-Exact($Pipe, [int]$Length) {
    $bytes = [byte[]]::new($Length); $offset = 0
    while ($offset -lt $Length) {
        $pending = $Pipe.ReadAsync($bytes, $offset, $Length - $offset)
        if (-not $pending.Wait(5000)) { Fail 'pipe_timeout' }
        $count = $pending.Result
        if ($count -le 0) { Fail 'pipe_truncated' }
        $offset += $count
    }
    return ,$bytes
}
function Read-HostState([string]$Name) {
    if ($Name -notmatch '^[A-Za-z0-9_-]{1,128}$') { Fail 'host_pipe_name_invalid' }
    $service = @(Get-CimInstance Win32_Service -Filter "Name='KermariaVpnNativeGateway'")
    if ($service.Count -ne 1 -or $service[0].State -ne 'Running' -or
        $service[0].StartName -notin @('LocalSystem','NT AUTHORITY\SYSTEM')) { Fail 'host_service_untrusted' }
    $pipe = [IO.Pipes.NamedPipeClientStream]::new('.', $Name, [IO.Pipes.PipeDirection]::InOut, [IO.Pipes.PipeOptions]::None, [Security.Principal.TokenImpersonationLevel]::Impersonation)
    try {
        $pipe.Connect(5000)
        if ([WireGuardRecipeNative]::PipeServerPid($pipe.SafePipeHandle) -ne [uint32]$service[0].ProcessId) { Fail 'host_pipe_identity_mismatch' }
        $request = [ordered]@{ operation='protocols'; requestId=[guid]::NewGuid().ToString('D'); leaseId=[guid]::Empty.ToString('D') }
        $payload = [Text.Encoding]::UTF8.GetBytes(($request | ConvertTo-Json -Compress))
        $head = [BitConverter]::GetBytes([int]$payload.Length)
        $pipe.Write($head,0,$head.Length); $pipe.Write($payload,0,$payload.Length); $pipe.Flush()
        $length = [BitConverter]::ToInt32((Read-Exact $pipe 4),0)
        if ($length -le 0 -or $length -gt 131072) { Fail 'host_reply_length_invalid' }
        $reply = [Text.Encoding]::UTF8.GetString((Read-Exact $pipe $length)) | ConvertFrom-Json
        if ($reply.success -ne $true -or $reply.state -ne 'ready' -or $null -eq $reply.protocolSelection) { Fail 'host_unavailable' }
        $enabled = @($reply.protocolSelection.enabled)
        if ($enabled.Count -ne 1 -or $enabled[0] -cne 'wireguard') { Fail 'host_not_wireguard_only' }
        return [bool]$reply.protocolSelection.canChange
    }
    finally { $pipe.Dispose() }
}
function Read-HostIdentity {
    $machine = @(Get-CimInstance Win32_ComputerSystemProduct)
    $service = @(Get-CimInstance Win32_Service -Filter "Name='KermariaVpnNativeGateway'")
    if ($machine.Count -ne 1 -or $service.Count -ne 1 -or $service[0].State -ne 'Running') { Fail 'host_identity_unavailable' }
    $uuid = [guid]$machine[0].UUID
    if ($uuid -eq [guid]::Empty -or [uint32]$service[0].ProcessId -eq 0) { Fail 'host_identity_unavailable' }
    $process = Get-Process -Id $service[0].ProcessId
    return Hash-Text ($uuid.ToString('D') + '|' + $service[0].ProcessId + '|' + $process.StartTime.ToUniversalTime().Ticks)
}
function Read-Rras {
    $service = @(Get-CimInstance Win32_Service -Filter "Name='RemoteAccess'")
    if ($service.Count -eq 0) { return 'absent' }
    if ($service.Count -ne 1 -or $service[0].State -ne 'Stopped') { Fail 'rras_not_stopped' }
    return 'stopped'
}
function Read-ReceiptBytes([string]$Path) {
    if (-not $Path) { Fail 'receipt_missing' }
    $info = Get-Item -LiteralPath $Path
    if ($info.PSIsContainer) { Fail 'receipt_size_invalid' }
    $reader = [IO.BinaryReader]::new([IO.File]::OpenRead($info.FullName))
    try { return ,($reader.ReadBytes(16385)) }
    finally { $reader.Dispose() }
}
function Read-CaptureTime($Value) {
    if ($Value -is [DateTimeOffset]) { return $Value }
    if ($Value -is [DateTime] -and $Value.Kind -ne [DateTimeKind]::Unspecified) {
        return [DateTimeOffset]$Value
    }
    $time = [DateTimeOffset]::MinValue
    if ($Value -is [string] -and [DateTimeOffset]::TryParseExact(
        $Value, 'o', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$time)) {
        return $time
    }
    Fail 'handshake_missing_or_stale'
}
function Require-FreshHandshake($Handshake, [DateTimeOffset]$ObservedAt) {
    $time = Read-CaptureTime $Handshake
    if ($time -gt $ObservedAt -or ($ObservedAt - $time).TotalSeconds -gt 180) {
        Fail 'handshake_missing_or_stale'
    }
}
function Read-Receipt([string]$Path, [string]$ExpectedPhase) {
    $bytes = Read-ReceiptBytes $Path
    if ($bytes.Length -eq 0 -or $bytes.Length -gt 16384) { Fail 'receipt_size_invalid' }
    $json = [Text.UTF8Encoding]::new($false,$true).GetString($bytes).TrimStart([char]0xFEFF)
    $r = ConvertFrom-Json -InputObject $json -AsHashtable -NoEnumerate
    if ($r -isnot [System.Collections.IDictionary] -or $r['schema'] -cne 'kermaria-wg-recipe-v1' -or
        $r['phase'] -cne $ExpectedPhase -or $r['runId'] -cne $RunId.ToString('D') -or
        $r['verdict'] -cne 'PASS') { Fail 'receipt_invalid' }
    if ($ExpectedPhase -eq 'Active') {
        if ($r['first'] -isnot [System.Collections.IDictionary] -or $r['second'] -isnot [System.Collections.IDictionary]) {
            Fail 'receipt_invalid'
        }
        # Freshness belongs to the capture, even when comparing archived receipts later.
        $observedAt = Read-CaptureTime $r['second']['timestampUtc']
        Require-FreshHandshake $r['first']['handshakeUtc'] $observedAt
        Require-FreshHandshake $r['second']['handshakeUtc'] $observedAt
    }
    # Hash the same bytes whose interface and lease the Closed phase verifies.
    return [pscustomobject]@{ Data=$r; Sha256=(Hash-Bytes $bytes) }
}
function Read-Ledger([string]$PhaseName, [string]$LeaseHash, [string]$PeerHash, [string]$AdapterGuid, [string]$Local, [string]$Peer, [uint64]$Luid) {
    try { return [WireGuardRecipeNative]::ReadLedger($StateRoot,$PhaseName,$LeaseHash,$PeerHash,$AdapterGuid,$Local,$Peer,$Luid) }
    catch { Fail 'host_ledger_unavailable_or_inconsistent' }
}
function Read-Peer($Adapter, [byte[]]$PeerAddress) {
    try { return [WireGuardRecipeNative]::Read($LibraryPath,$LibrarySha256,$Adapter.Name,[uint32]$Adapter.ifIndex,$PeerAddress) }
    catch {
        $cause = $_.Exception
        if ($cause -is [Management.Automation.MethodInvocationException] -and $null -ne $cause.InnerException) { $cause = $cause.InnerException }
        if ($cause -is [WireGuardRecipeNative+ObservationException]) { Fail $cause.Code }
        Fail 'wireguard_observation_failed'
    }
}
function Write-Receipt($Value) {
    $full = [IO.Path]::GetFullPath($OutputPath)
    $bytes = [Text.UTF8Encoding]::new($false).GetBytes(($Value | ConvertTo-Json -Depth 8))
    $stream = [IO.FileStream]::new($full,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try { $stream.Write($bytes,0,$bytes.Length); $stream.Flush($true) } finally { $stream.Dispose() }
}
function Read-Adapter([string]$Name) {
    $items = @(Get-NetAdapter -IncludeHidden | Where-Object { $_.Name -ceq $Name })
    if ($items.Count -ne 1 -or $items[0].Name -cnotmatch '^Kermaria VPN [0-9a-f]{32}$') { Fail 'adapter_not_unique' }
    return $items[0]
}
function Check-Route($Adapter, [string]$Local, [string]$Peer) {
    $localAddr = [Net.IPAddress]::Parse($Local); $peerAddr = [Net.IPAddress]::Parse($Peer)
    if ($localAddr.AddressFamily -ne 'InterNetwork' -or $peerAddr.AddressFamily -ne 'InterNetwork') { Fail 'ipv4_required' }
    $assigned = @(Get-NetIPAddress -AddressFamily IPv4 -InterfaceIndex $Adapter.ifIndex |
        Where-Object { $_.IPAddress -ceq $localAddr.ToString() -and $_.PrefixLength -eq 32 })
    if ($assigned.Count -ne 1) { Fail 'local_address_mismatch' }
    $routes = @(Find-NetRoute -RemoteIPAddress $peerAddr.ToString() | Where-Object { $null -ne $_.PSObject.Properties['DestinationPrefix'] })
    if ($routes.Count -ne 1 -or $routes[0].InterfaceIndex -ne $Adapter.ifIndex -or
        $routes[0].DestinationPrefix -cne ($peerAddr.ToString() + '/32') -or $routes[0].NextHop -cne '0.0.0.0') { Fail 'peer_route_mismatch' }
}
try {
    if ($RunId -eq [guid]::Empty) { Fail 'run_id_invalid' }
    if ($Phase -ne 'Compare') {
        Add-Type -LiteralPath (Join-Path $PSScriptRoot 'WireGuardRecipeNative.cs')
        $rras = Read-Rras
        $hostIdentity = Read-HostIdentity
        $canChange = Read-HostState $HostPipe
        $receipt = [ordered]@{ schema='kermaria-wg-recipe-v1'; runId=$RunId.ToString('D'); phase=$Phase;
            timestampUtc=[DateTimeOffset]::UtcNow.ToString('o'); verdict='PASS'; rras=$rras; hostReady=$true; hostCanChange=$canChange; hostIdentitySha256=$hostIdentity }
        if ($Phase -eq 'Baseline') {
            if (-not $canChange) { Fail 'host_not_idle' }
            $ledger = Read-Ledger 'Baseline' '' '' '' '' '' 0
            if ($ledger.State -cne 'idle') { Fail 'ledger_not_idle' }
            $receipt.ledgerState = $ledger.State
            $existing = @(Get-NetAdapter -IncludeHidden | Where-Object { $_.Name -cmatch '^Kermaria VPN [0-9a-f]{32}$' })
            if ($existing.Count -ne 0) { Fail 'preexisting_kermaria_adapter' }
            $receipt.adapterCount = 0
            if ((Read-Rras) -cne $rras -or -not (Read-HostState $HostPipe)) { Fail 'host_changed' }
            $null = Read-Ledger 'Baseline' '' '' '' '' '' 0
        }
        elseif ($Phase -eq 'Active') {
            if ($canChange) { Fail 'host_has_no_reservation' }
            if (-not $AdapterName -or -not $LibraryPath -or -not $LibrarySha256 -or -not $LocalIp -or -not $PeerIp) { Fail 'active_scope_missing' }
            $peer = [Net.IPAddress]::Parse($PeerIp)
            if ($peer.AddressFamily -ne 'InterNetwork') { Fail 'ipv4_required' }
            $adapter = Read-Adapter $AdapterName
            Check-Route $adapter $LocalIp $PeerIp
            $first = Read-Peer $adapter ($peer.GetAddressBytes())
            $ledgerFirst = Read-Ledger 'Active' '' $first.PeerSha256 (([guid]$adapter.InterfaceGuid).ToString('D')) $LocalIp ($peer.ToString()) $first.InterfaceLuid
            $t1 = [DateTimeOffset]::UtcNow
            Start-Sleep -Seconds $SampleSeconds
            $again = Read-Adapter $AdapterName
            if ($again.InterfaceGuid -ne $adapter.InterfaceGuid -or $again.ifIndex -ne $adapter.ifIndex) { Fail 'adapter_replaced' }
            Check-Route $again $LocalIp $PeerIp
            $second = Read-Peer $again ($peer.GetAddressBytes())
            $ledgerSecond = Read-Ledger 'Active' '' $second.PeerSha256 (([guid]$again.InterfaceGuid).ToString('D')) $LocalIp ($peer.ToString()) $second.InterfaceLuid
            $t2 = [DateTimeOffset]::UtcNow
            if ($ledgerFirst.LeaseIdSha256 -cne $ledgerSecond.LeaseIdSha256) { Fail 'lease_changed' }
            if ($first.PeerSha256 -cne $second.PeerSha256 -or $first.DriverVersion -ne $second.DriverVersion) { Fail 'peer_or_driver_changed' }
            foreach ($sample in @($first,$second)) {
                Require-FreshHandshake $sample.LastHandshakeUtc $t2
            }
            if ($second.Tx -le $first.Tx -or $second.Rx -le $first.Rx) { Fail 'bidirectional_counters_not_increasing' }
            if ((Read-Rras) -cne $rras -or (Read-HostState $HostPipe)) { Fail 'host_changed' }
            $receipt.timestampUtc = $t2.ToString('o')
            $receipt.interfaceIndex = [uint32]$adapter.ifIndex
            $receipt.interfaceIdSha256 = Hash-InterfaceId ([string]$adapter.InterfaceGuid)
            $receipt.ledgerState = 'active'; $receipt.leaseIdSha256 = $ledgerFirst.LeaseIdSha256
            $receipt.peerPublicKeySha256 = $first.PeerSha256
            $receipt.driverVersion = $first.DriverVersion
            $receipt.first = @{ timestampUtc=$t1.ToString('o'); tx=$first.Tx; rx=$first.Rx; handshakeUtc=$first.LastHandshakeUtc.ToString('o') }
            $receipt.second = @{ timestampUtc=$t2.ToString('o'); tx=$second.Tx; rx=$second.Rx; handshakeUtc=$second.LastHandshakeUtc.ToString('o') }
            $receipt.peerHostPrefixMatched = $true; $receipt.windowsSelectedPeerRouteMatched = $true
        }
        else {
            if (-not $canChange) { Fail 'host_still_reserved' }
            $activeInput = Read-Receipt $ActiveReceipt 'Active'
            $active = $activeInput.Data
            $ledger = Read-Ledger 'Closed' $active.leaseIdSha256 '' '' '' '' 0
            if ($ledger.State -cne 'closed') { Fail 'ledger_not_closed' }
            $receipt.ledgerState = $ledger.State; $receipt.leaseIdSha256 = $ledger.LeaseIdSha256
            $index = [uint32]$active.interfaceIndex
            if ($index -eq 0) { Fail 'active_index_invalid' }
            $adapters = @(Get-NetAdapter -IncludeHidden | Where-Object { (Hash-InterfaceId ([string]$_.InterfaceGuid)) -ceq $active.interfaceIdSha256 })
            $addresses = @(Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.InterfaceIndex -eq $index })
            $routes = @(Get-NetRoute -AddressFamily IPv4 | Where-Object { $_.InterfaceIndex -eq $index })
            if ($adapters.Count -ne 0 -or $addresses.Count -ne 0 -or $routes.Count -ne 0) { Fail 'interface_or_network_not_restored' }
            if ((Read-Rras) -cne $rras -or -not (Read-HostState $HostPipe)) { Fail 'host_changed' }
            $null = Read-Ledger 'Closed' $active.leaseIdSha256 '' '' '' '' 0
            $receipt.priorInterfaceAbsent = $true; $receipt.priorIndexAddressCount = 0; $receipt.priorIndexRouteCount = 0
            $receipt.activeReceiptSha256 = $activeInput.Sha256
        }
    }
    else {
        $baseline = (Read-Receipt $BaselineReceipt 'Baseline').Data
        $activeInput = Read-Receipt $ActiveReceipt 'Active'
        $active = $activeInput.Data
        $closed = (Read-Receipt $ClosedReceipt 'Closed').Data
        if ($closed['activeReceiptSha256'] -isnot [string] -or $closed['activeReceiptSha256'] -cne $activeInput.Sha256) {
            Fail 'closed_active_receipt_mismatch'
        }
        if ([DateTimeOffset]$baseline.timestampUtc -ge [DateTimeOffset]$active.first.timestampUtc -or
            [DateTimeOffset]$active.second.timestampUtc -ge [DateTimeOffset]$closed.timestampUtc -or
            $baseline.rras -notin @('absent','stopped') -or $active.rras -notin @('absent','stopped') -or $closed.rras -notin @('absent','stopped') -or
            $baseline.hostReady -ne $true -or $active.hostReady -ne $true -or $closed.hostReady -ne $true -or
            $baseline.hostCanChange -ne $true -or $active.hostCanChange -ne $false -or $closed.hostCanChange -ne $true -or
            $active.peerPublicKeySha256 -cnotmatch '^[A-F0-9]{64}$' -or $active.leaseIdSha256 -cnotmatch '^[A-F0-9]{64}$' -or
            [uint32]$active.driverVersion -eq 0 -or [DateTimeOffset]$active.first.timestampUtc -ge [DateTimeOffset]$active.second.timestampUtc -or
            $baseline.hostIdentitySha256 -cne $active.hostIdentitySha256 -or $active.hostIdentitySha256 -cne $closed.hostIdentitySha256 -or
            $baseline.ledgerState -cne 'idle' -or $active.ledgerState -cne 'active' -or $closed.ledgerState -cne 'closed' -or
            $active.leaseIdSha256 -cne $closed.leaseIdSha256 -or
            $active.peerHostPrefixMatched -ne $true -or $active.windowsSelectedPeerRouteMatched -ne $true -or
            [uint64]$active.second.tx -le [uint64]$active.first.tx -or [uint64]$active.second.rx -le [uint64]$active.first.rx -or
            $closed.priorInterfaceAbsent -ne $true -or $closed.priorIndexAddressCount -ne 0 -or $closed.priorIndexRouteCount -ne 0) { Fail 'receipt_sequence_invalid' }
        $receipt = [ordered]@{schema='kermaria-wg-recipe-v1'; runId=$RunId.ToString('D'); phase='Compare';
            timestampUtc=[DateTimeOffset]::UtcNow.ToString('o'); verdict='PASS'; scope='server_native_observation_only';
            activeReceiptSha256=$activeInput.Sha256;
            note='Managed admission, bidirectional application delivery and revocation of this lease require independent evidence.'}
    }
    if ($Phase -ne 'Compare' -and (Read-HostIdentity) -cne $hostIdentity) { Fail 'host_restarted_or_changed' }
    Write-Receipt $receipt
    Write-Output "PASS $Phase"
    exit 0
}
catch {
    # Never print raw native errors, identities, IP addresses, pipe replies or configuration.
    $code = if ($_.Exception.Message -cmatch '^[a-z][a-z0-9_]{2,100}$') { $_.Exception.Message } else { $_.Exception.GetType().Name }
    try { Write-Receipt ([ordered]@{schema='kermaria-wg-recipe-v1'; runId=$RunId.ToString('D'); phase=$Phase;
        timestampUtc=[DateTimeOffset]::UtcNow.ToString('o'); verdict='FAIL'; errorCode=$code}) } catch { }
    Write-Error -ErrorAction Continue "FAIL $Phase : $code"
    exit 1
}
