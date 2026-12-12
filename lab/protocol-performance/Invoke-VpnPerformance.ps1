[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$SourceAddress,
    [Parameter(Mandatory)][string]$PeerAddress,
    [Parameter(Mandatory)][ValidateRange(1,2147483647)][int]$InterfaceIndex,
    [Parameter(Mandatory)][ValidateRange(1024,65535)][int]$Port,
    [Parameter(Mandatory)][string]$IperfPath,
    [Parameter(Mandatory)][ValidatePattern('^[0-9A-Fa-f]{64}$')][string]$IperfSha256,
    [ValidatePattern('^[0-9A-Fa-f]{64}$')][string]$CygwinSha256,
    [Parameter(Mandatory)][ValidateSet('Native','SoftEther','Before','After','Loopback')][string]$Stage,
    [Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$')][string]$Scenario,
    [Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$')][string]$Engine,
    [Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$')][string]$Receipt,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [ValidateRange(1,10)][int]$Passes = 3,
    [ValidateRange(3,120)][int]$Seconds = 15,
    [ValidateRange(0,10)][int]$OmitSeconds = 1,
    [ValidateNotNullOrEmpty()][ValidateRange(1,16)][int[]]$TcpStreams = @(1,4),
    [ValidateNotNullOrEmpty()][ValidateRange(1,10000)][int[]]$UdpMbps = @(10,50),
    [ValidateRange(64,8192)][int]$UdpPayloadBytes = 1200,
    [ValidateRange(0,1800)][int]$EnduranceSeconds = 0,
    [ValidateRange(3,100)][int]$PingCount = 20,
    [ValidateRange(100,8972)][int]$DfCeiling = 1472,
    [ValidateNotNullOrEmpty()][ValidateSet('forward','reverse')][string[]]$Directions = @('forward','reverse'),
    [switch]$TcpOnly,
    [switch]$UdpOnly,
    [switch]$SkipServerOutput,
    [switch]$SkipIcmp
)

$ErrorActionPreference = 'Stop'

function ConvertTo-Ipv4Literal([string]$Address) {
    $parsed = [System.Net.IPAddress]::None
    if ($Address -notmatch '^\d{1,3}(\.\d{1,3}){3}$' -or
        -not [System.Net.IPAddress]::TryParse($Address, [ref]$parsed) -or
        $parsed.ToString() -cne $Address -or $parsed.GetAddressBytes()[0] -ge 224 -or
        $parsed.GetAddressBytes()[0] -eq 0) {
        throw 'Use an IPv4 unicast literal.'
    }
    $parsed
}

function Get-AttestedRoute {
    $resolved = @(Find-NetRoute -LocalIPAddress $SourceAddress -RemoteIPAddress $PeerAddress)
    $source = @($resolved | Where-Object { $_.CimClass.CimClassName -eq 'MSFT_NetIPAddress' })
    $route = @($resolved | Where-Object { $_.CimClass.CimClassName -eq 'MSFT_NetRoute' })
    if ($source.Count -ne 1 -or $route.Count -ne 1 -or $source[0].IPAddress -ne $SourceAddress -or
        $source[0].AddressState -ne 'Preferred' -or $source[0].InterfaceIndex -ne $InterfaceIndex -or
        $route[0].InterfaceIndex -ne $InterfaceIndex) {
        throw 'The source or route does not match the authorized interface.'
    }
    $ip = Get-NetIPInterface -InterfaceIndex $InterfaceIndex -AddressFamily IPv4
    [pscustomobject]@{
        index = $InterfaceIndex
        mtu = [long]$ip.NlMtu
        prefix = $route[0].DestinationPrefix
        nextHop = $route[0].NextHop
    }
}

function Assert-AttestedRoute($Expected) {
    $actual = Get-AttestedRoute
    if ($Expected.mtu -ne $actual.mtu -or $Expected.prefix -ne $actual.prefix -or
        $Expected.nextHop -ne $actual.nextHop) {
        throw 'The route or MTU changed during the campaign.'
    }
}

function Write-JsonFile($Data, [string]$Name) {
    $Data | ConvertTo-Json -Depth 9 | Set-Content -LiteralPath (Join-Path $runRoot $Name) -Encoding UTF8
}

function Invoke-PinnedPing([int]$Size, [switch]$DontFragment) {
    $options = @('-4','-n','1','-w','750','-S',$SourceAddress,'-l',"$Size")
    if ($DontFragment) { $options += '-f' }
    $reply = & "$env:SystemRoot\System32\PING.EXE" @options $PeerAddress
    # Match the reply line only. The prefix for "time" varies with the OS language.
    $match = [regex]::Match(($reply -join [Environment]::NewLine), '(?<relation>[=<])\s*(?<ms>\d+)\s*ms\s+TTL=\d+', 'IgnoreCase')
    $received = $LASTEXITCODE -eq 0 -and $match.Success
    [pscustomobject]@{
        received = $received
        rttMs = $(if ($received) { [int]$match.Groups['ms'].Value } else { $null })
        belowResolution = $received -and $match.Groups['relation'].Value -eq '<'
    }
}

function Measure-Icmp {
    Assert-AttestedRoute $initialRoute
    $samples = @(1..$PingCount | ForEach-Object {
        if ($_ -ne 1) { Start-Sleep -Milliseconds 100 }
        Invoke-PinnedPing -Size 32
    })
    $times = @($samples | Where-Object received | ForEach-Object {
        if ($_.belowResolution) { 0 } else { $_.rttMs }
    } | Sort-Object)
    $n = $times.Count
    $report = [ordered]@{
        sent = $samples.Count
        received = $n
        minMs = $(if ($n) { $times[0] } else { $null })
        medianMs = $(if ($n) { ($times[[int][math]::Floor(($n-1)/2)] + $times[[int][math]::Floor($n/2)])/2.0 } else { $null })
        p95Ms = $(if ($n) { $times[[int][math]::Ceiling($n*0.95)-1] } else { $null })
        belowResolution = @($samples | Where-Object belowResolution).Count
        samples = $samples
        dfPayloadCeiling = $DfCeiling
        dfPayloadEchoed = $null
        dfIpv4PacketBytesEchoed = $null
        dfProbes = @()
    }
    if ($n -gt 0) {
        $low = 0
        $high = $DfCeiling
        $probes = while ($low -lt $high) {
            $size = [int][math]::Ceiling(($low + $high)/2)
            $ok = (Invoke-PinnedPing -Size $size -DontFragment).received
            if (-not $ok) { $ok = (Invoke-PinnedPing -Size $size -DontFragment).received }
            [pscustomobject]@{payloadBytes=$size; received=$ok}
            if ($ok) { $low = $size } else { $high = $size - 1 }
        }
        if ($low -gt 0) {
            $report.dfPayloadEchoed = $low
            $report.dfIpv4PacketBytesEchoed = $low + 28
        }
        $report.dfProbes = @($probes)
    }
    Assert-AttestedRoute $initialRoute
    $report
}

function Invoke-IperfCell([string]$Load, [int]$Pass, [string]$Direction, [int]$Duration,
                          [int]$Streams, [int]$OfferedMbps) {
    $name = "$Load-$Pass-$Direction-p$Streams-b$OfferedMbps"
    Assert-AttestedRoute $initialRoute
    $options = @('-4','-c',$PeerAddress,'-B',$SourceAddress,'-p',"$Port",'-t',"$Duration",
        '-O',"$OmitSeconds",'-P',"$Streams",'-J','--connect-timeout','5000')
    if (-not $SkipServerOutput) { $options += '--get-server-output' }
    if ($Direction -eq 'reverse') { $options += '-R' }
    if ($Load -eq 'udp') {
        $options += @('-u','-b',('{0}M' -f $OfferedMbps),'-l',"$UdpPayloadBytes",'--dont-fragment')
    }
    $raw = Join-Path $runRoot "$name.json"
    $started = [DateTimeOffset]::UtcNow
    $launch = @{
        FilePath = $exe
        WorkingDirectory = $iperfDirectory
        ArgumentList = $options
        WindowStyle = 'Hidden'
        PassThru = $true
        RedirectStandardOutput = $raw
        RedirectStandardError = (Join-Path $runRoot "$name.err")
    }
    $process = Start-Process @launch
    try {
        $null = $process.Handle
        if (-not $process.WaitForExit(($Duration + $OmitSeconds + 20) * 1000)) {
            throw "iperf timed out for $name."
        }
        if ($null -eq $process.ExitCode -or $process.ExitCode -ne 0) {
            throw "iperf failed for $name (exit $($process.ExitCode))."
        }
    } finally {
        if (-not $process.HasExited) { $process.Kill(); $null = $process.WaitForExit(3000) }
        $process.Dispose()
    }
    $ended = [DateTimeOffset]::UtcNow
    Assert-AttestedRoute $initialRoute
    $data = Get-Content -LiteralPath $raw -Raw | ConvertFrom-Json
    $connections = @($data.start.connected | Where-Object { $null -ne $_ })
    $test = $data.start.test_start
    $transport = if ($Load -eq 'udp') { 'UDP' } else { 'TCP' }
    if ($data.error -or -not $data.end -or $connections.Count -ne $Streams -or
        $test.protocol -ne $transport -or $test.duration -ne $Duration -or $test.omit -ne $OmitSeconds -or
        [bool]$test.reverse -ne ($Direction -eq 'reverse') -or
        @($connections | Where-Object { $_.local_host -ne $SourceAddress -or
            $_.remote_host -ne $PeerAddress -or $_.remote_port -ne $Port }).Count -ne 0) {
        throw "Unattested iperf result for $name."
    }
    # In iperf 3.22 TCP both sum objects can identify the local sender. Use the named summaries.
    $tx = $data.end.sum_sent
    $rx = $data.end.sum_received
    if ($null -eq $rx.bits_per_second -or $tx.bytes -le 0 -or $rx.seconds -lt ($Duration * 0.9) -or
        ($Load -ne 'udp' -and $rx.bytes -le 0) -or
        ($Load -eq 'udp' -and ($test.blksize -ne $UdpPayloadBytes -or $test.target_bitrate -ne ($OfferedMbps * 1000000L) -or
            $null -eq $rx.jitter_ms -or $null -eq $rx.lost_percent -or $rx.packets -le 0))) {
        throw "Incomplete receiver result for $name."
    }
    [pscustomobject]@{
        load = $Load
        pass = $Pass
        direction = $Direction
        seconds = $Duration
        omitSeconds = $OmitSeconds
        streams = $Streams
        offeredMbps = $(if ($Load -eq 'udp') { $OfferedMbps } else { $null })
        udpPayloadBytes = $(if ($Load -eq 'udp') { $UdpPayloadBytes } else { $null })
        startedUtc = $started.ToString('O')
        endedUtc = $ended.ToString('O')
        receivedSeconds = $rx.seconds
        receivedBytes = $rx.bytes
        receiverMbps = $rx.bits_per_second / 1e6
        senderMbps = $tx.bits_per_second / 1e6
        jitterMs = $(if ($Load -eq 'udp') { $rx.jitter_ms } else { $null })
        lossPercent = $(if ($Load -eq 'udp') { $rx.lost_percent } else { $null })
        lostPackets = $(if ($Load -eq 'udp') { $rx.lost_packets } else { $null })
        packets = $(if ($Load -eq 'udp') { $rx.packets } else { $null })
        retransmissions = $(if ($transport -eq 'TCP') { $tx.retransmits } else { $null })
        tcpMssBytes = $(if ($transport -eq 'TCP') { $data.start.tcp_mss_default } else { $null })
        iperfClientCpuPercent = $data.end.cpu_utilization_percent.host_total
        iperfPeerCpuPercent = $data.end.cpu_utilization_percent.remote_total
        resultFile = "$name.json"
    }
}

$Stage = @('Native','SoftEther','Before','After','Loopback') | Where-Object { $_ -eq $Stage }
$sourceIp = ConvertTo-Ipv4Literal $SourceAddress
$peerIp = ConvertTo-Ipv4Literal $PeerAddress
$loopbackSource = [System.Net.IPAddress]::IsLoopback($sourceIp)
$loopbackPeer = [System.Net.IPAddress]::IsLoopback($peerIp)
if (($Stage -eq 'Loopback' -and (-not $loopbackSource -or -not $loopbackPeer)) -or
    ($Stage -ne 'Loopback' -and ($loopbackSource -or $loopbackPeer -or $sourceIp.Equals($peerIp))) -or
    $Engine -match 'QUIC') {
    throw 'The stage and addresses or engine are incompatible.'
}
$Directions = @($Directions | ForEach-Object { $_.ToLowerInvariant() })
if (@($Directions | Select-Object -Unique).Count -ne $Directions.Count -or
    @($TcpStreams | Select-Object -Unique).Count -ne $TcpStreams.Count -or
    @($UdpMbps | Select-Object -Unique).Count -ne $UdpMbps.Count -or
    ($EnduranceSeconds -gt 0 -and $EnduranceSeconds -lt 30)) {
    throw 'Use unique load settings and an endurance duration of at least 30 seconds.'
}
if (($TcpOnly -and $UdpOnly) -or ($UdpOnly -and $EnduranceSeconds -gt 0)) {
    throw 'UDP-only runs cannot request TCP-only mode or TCP endurance.'
}
$activeTcpStreams = @($TcpStreams | Where-Object { -not $UdpOnly })
$initialRoute = Get-AttestedRoute
$exe = (Get-Item -LiteralPath $IperfPath).FullName
$iperfDirectory = Split-Path -LiteralPath $exe
if ((Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash -ne $IperfSha256) {
    throw 'Unexpected iperf SHA-256.'
}
$dll = Join-Path $iperfDirectory 'cygwin1.dll'
if ((Test-Path -LiteralPath $dll) -or $CygwinSha256) {
    if (-not $CygwinSha256 -or -not (Test-Path -LiteralPath $dll -PathType Leaf) -or
        (Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash -ne $CygwinSha256) {
        throw 'Unexpected or unpinned cygwin1.dll.'
    }
}
$version = @(& $exe --version)
if ($LASTEXITCODE -ne 0 -or $version.Count -eq 0 -or $version[0] -notmatch '^iperf 3\.') {
    throw 'Unrecognized iperf3 version.'
}

$runRoot = (New-Item -ItemType Directory -Path $OutputDirectory -ErrorAction Stop).FullName
$manifest = [ordered]@{
    schema = 1
    state = 'running'
    stage = $Stage
    scenario = $Scenario
    engine = $Engine
    receipt = $Receipt
    startedUtc = [DateTimeOffset]::UtcNow.ToString('O')
    source = $SourceAddress
    peer = $PeerAddress
    port = $Port
    route = $initialRoute
    iperfVersion = $version[0]
    iperfSha256 = $IperfSha256.ToUpperInvariant()
    cygwinSha256 = $CygwinSha256.ToUpperInvariant()
    passes = $Passes
    seconds = $Seconds
    omitSeconds = $OmitSeconds
    directions = $Directions
    requestServerOutput = -not $SkipServerOutput
    tcpStreams = $activeTcpStreams
    udpMbps = @($UdpMbps | Where-Object { -not $TcpOnly })
    udpPayloadBytes = $(if (-not $TcpOnly) { $UdpPayloadBytes } else { $null })
    enduranceSeconds = $EnduranceSeconds
}
Write-JsonFile $manifest 'run.json'
try {
    if (-not $SkipIcmp) { Write-JsonFile (Measure-Icmp) 'icmp.json' }
    $rows = [System.Collections.Generic.List[object]]::new()
    foreach ($pass in 1..$Passes) {
        foreach ($direction in $Directions) {
            foreach ($streams in $activeTcpStreams) {
                $rows.Add((Invoke-IperfCell 'tcp' $pass $direction $Seconds $streams 0))
            }
            if (-not $TcpOnly) {
                foreach ($rate in $UdpMbps) {
                    $rows.Add((Invoke-IperfCell 'udp' $pass $direction $Seconds 1 $rate))
                }
            }
        }
        Write-JsonFile @{rows=@($rows.ToArray())} 'cells.json'
    }
    if ($EnduranceSeconds -gt 0) {
        foreach ($direction in $Directions) {
            $rows.Add((Invoke-IperfCell 'endurance' 1 $direction $EnduranceSeconds $TcpStreams[-1] 0))
            Write-JsonFile @{rows=@($rows.ToArray())} 'cells.json'
        }
    }
    $manifest.state = 'complete'
} catch {
    $manifest.state = 'failed'
    if ($null -ne $rows) { Write-JsonFile @{rows=@($rows.ToArray())} 'cells.json' }
    throw
} finally {
    $manifest.endedUtc = [DateTimeOffset]::UtcNow.ToString('O')
    Write-JsonFile $manifest 'run.json'
}
$runRoot
