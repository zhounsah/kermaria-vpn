# Windows loopback validation of the measurement tools. No VPN configuration is touched.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$IperfPath,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [ValidateRange(1,3)][int]$Passes = 1,
    [switch]$SkipServerOutput,
    [switch]$UdpOnly
)

$ErrorActionPreference = 'Stop'
$exe = (Get-Item -LiteralPath $IperfPath).FullName
$binaryDirectory = Split-Path -LiteralPath $exe
$exePin = 'BCAFBA4AFF825FA94685B6B3D049F8B1338C69E6DC1D06E6A00AC046191E4999'
$dllPin = 'D66788FCE4EF1CE787FC1A83F2DD1E063E58BBF0D48AD93164EE195A983C035E'
if ((Get-FileHash -LiteralPath $exe).Hash -ne $exePin -or
    (Get-FileHash -LiteralPath (Join-Path $binaryDirectory 'cygwin1.dll')).Hash -ne $dllPin) {
    throw 'The smoke test requires the approved Speed8 binary pair.'
}
$address = [Net.IPAddress]::Loopback
$index = (Get-NetIPAddress -IPAddress $address.IPAddressToString -AddressFamily IPv4).InterfaceIndex
$port = $null
foreach ($candidate in (40000..45000 | Get-Random -Count 15)) {
    $tcp = [Net.Sockets.TcpListener]::new($address, $candidate)
    $udp = $null
    try {
        $tcp.Start()
        $udp = [Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new($address, $candidate))
        $port = $candidate
        break
    } catch [Net.Sockets.SocketException] {
        continue
    } finally {
        if ($udp) { $udp.Dispose() }
        $tcp.Stop()
    }
}
if (-not $port) { throw 'No TCP/UDP loopback test port available.' }
$root = (New-Item -Path $OutputDirectory -ItemType Directory).FullName
$run = Join-Path $root 'run'
$resources = Join-Path $root 'resources-Peer.jsonl'
$serverOptions = @{
    FilePath = $exe
    ArgumentList = @('-s','-4','-B',$address.IPAddressToString,'-p',"$port",'-J')
    WorkingDirectory = $binaryDirectory
    WindowStyle = 'Hidden'
    PassThru = $true
    RedirectStandardOutput = (Join-Path $root 'server-output.txt')
    RedirectStandardError = (Join-Path $root 'server-error.txt')
}
$server = Start-Process @serverOptions
$job = $null
try {
    $null = $server.Handle
    $until = [DateTimeOffset]::UtcNow.AddSeconds(10)
    do {
        if ($server.HasExited -or [DateTimeOffset]::UtcNow -gt $until) { throw 'Loopback listener did not start.' }
        $ready = Get-NetTCPConnection -LocalAddress $address.IPAddressToString -LocalPort $port -OwningProcess $server.Id -State Listen -ErrorAction SilentlyContinue
        if (-not $ready) { Start-Sleep -Milliseconds 100 }
    } until ($ready)
    $samplerPath = Join-Path $PSScriptRoot 'Measure-VpnPerformanceResources.ps1'
    $job = Start-Job -ArgumentList $samplerPath,$server.Id,$resources -ScriptBlock {
        param($scriptPath, $serverId, $file)
        & $scriptPath -Role Peer -ProcessId $serverId -SampleGuestCpu -SampleTcpV4 -IntervalSeconds 1 -Seconds 180 -OutputPath $file
    }
    $until = [DateTimeOffset]::UtcNow.AddSeconds(15)
    while (-not (Test-Path -LiteralPath $resources) -or (Get-Item -LiteralPath $resources).Length -eq 0) {
        if ($job.State -ne 'Running' -or [DateTimeOffset]::UtcNow -gt $until) {
            Receive-Job $job
            throw 'The resource collector did not start.'
        }
        Start-Sleep -Milliseconds 100
    }
    $options = @{
        SourceAddress = $address.IPAddressToString
        PeerAddress = $address.IPAddressToString
        InterfaceIndex = $index
        Port = $port
        IperfPath = $exe
        IperfSha256 = $exePin
        CygwinSha256 = $dllPin
        Stage = 'Loopback'
        Scenario = 'local'
        Engine = 'iperf-local'
        Receipt = 'local-smoke'
        OutputDirectory = $run
        Passes = $Passes
        Seconds = 3
        PingCount = 5
        TcpStreams = @(1)
        UdpMbps = @(10)
        SkipServerOutput = $SkipServerOutput
        UdpOnly = $UdpOnly
    }
    $null = & (Join-Path $PSScriptRoot 'Invoke-VpnPerformance.ps1') @options
    if ($job.State -ne 'Running') { Receive-Job $job; throw 'Collector ended early.' }
} finally {
    try {
        if ($job) {
            Stop-Job $job
            Remove-Job $job
        }
    } finally {
        if (-not $server.HasExited) { $server.Kill(); $null = $server.WaitForExit(3000) }
        $server.Dispose()
    }
}
if (Get-NetTCPConnection -LocalAddress $address.IPAddressToString -LocalPort $port -State Listen -ErrorAction SilentlyContinue) {
    throw 'A listener remains on the loopback test port.'
}
Move-Item -LiteralPath $resources -Destination (Join-Path $run 'resources-Peer.jsonl')
$measured = Get-Content -LiteralPath (Join-Path $run 'cells.json') -Raw | ConvertFrom-Json
$cellsPerPass = if ($UdpOnly) { 2 } else { 4 }
if ($measured.rows.Count -ne $cellsPerPass * $Passes -or @($measured.rows | Where-Object { $_.receivedBytes -le 0 }).Count) {
    throw 'Unexpected loopback cell count or empty delivery.'
}
$run
