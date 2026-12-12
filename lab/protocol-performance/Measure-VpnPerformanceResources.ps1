[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Client','Server','Peer','Proxy')][string]$Role,
    [ValidateRange(1,2147483647)][int[]]$ProcessId = @(),
    [ValidateRange(1,2147483647)][int[]]$InterfaceIndex = @(),
    [Parameter(Mandatory)][string]$OutputPath,
    [ValidateRange(1,7200)][int]$Seconds = 600,
    [ValidateRange(1,60)][int]$IntervalSeconds = 2,
    [switch]$SampleGuestCpu,
    [switch]$SampleTcpV4
)

$ErrorActionPreference = 'Stop'
if (@($ProcessId | Select-Object -Unique).Count -ne $ProcessId.Count -or
    @($InterfaceIndex | Select-Object -Unique).Count -ne $InterfaceIndex.Count) {
    throw 'Process and interface IDs must be unique.'
}
$output = [System.IO.Path]::GetFullPath($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath))
$processes = @(foreach ($id in $ProcessId) {
    $target = Get-Process -Id $id
    [pscustomobject]@{ id = $id; started = $target.StartTime.ToUniversalTime().ToString('O'); name = $target.ProcessName }
})
$interfaces = @(foreach ($index in $InterfaceIndex) {
    $adapter = Get-NetAdapter -InterfaceIndex $index -IncludeHidden
    [pscustomobject]@{ index = $index; guid = $adapter.InterfaceGuid }
})

if ($SampleGuestCpu -and -not ('VpnPerformance.SystemCpu' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
namespace VpnPerformance {
    public static class SystemCpu {
        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetSystemTimes(out ulong idle, out ulong kernel, out ulong user);

        public static ulong[] Read() {
            ulong idle, kernel, user;
            if (!GetSystemTimes(out idle, out kernel, out user))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            return new ulong[] { idle, kernel + user };
        }
    }
}
'@
}
$cpuPrevious = if ($SampleGuestCpu) { [VpnPerformance.SystemCpu]::Read() }
$encoding = [System.Text.UTF8Encoding]::new($false)
$stream = [System.IO.File]::Open($output, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::Read)
$writer = [System.IO.StreamWriter]::new($stream, $encoding)
$clock = [Diagnostics.Stopwatch]::StartNew()
try {
    for ($next = 0; $next -lt $Seconds; $next += $IntervalSeconds) {
        $delay = [int][Math]::Max(0.0, ($next - $clock.Elapsed.TotalSeconds) * 1000)
        if ($delay -gt 0) { Start-Sleep -Milliseconds $delay }
        if ($clock.Elapsed.TotalSeconds -ge $Seconds) { break }
        $start = [DateTimeOffset]::UtcNow
        $procSamples = @(foreach ($expected in $processes) {
            $found = Get-Process -Id $expected.id -ErrorAction SilentlyContinue
            $present = $null -ne $found -and $null -ne $found.StartTime -and $found.StartTime.ToUniversalTime().ToString('O') -eq $expected.started
            [pscustomobject]@{
                id = $expected.id
                started = $expected.started
                name = $expected.name
                present = $present
                cpuSeconds = $(if ($present) { $found.CPU } else { $null })
                workingSetBytes = $(if ($present) { $found.WorkingSet64 } else { $null })
                privateBytes = $(if ($present) { $found.PrivateMemorySize64 } else { $null })
            }
        })
        $interfaceSamples = @(foreach ($expected in $interfaces) {
            $found = Get-NetAdapter -InterfaceIndex $expected.index -IncludeHidden -ErrorAction SilentlyContinue
            $same = $null -ne $found -and $found.InterfaceGuid -eq $expected.guid
            $counters = if ($same) { Get-NetAdapterStatistics -Name ([WildcardPattern]::Escape($found.Name)) -IncludeHidden -ErrorAction SilentlyContinue }
            [pscustomobject]@{
                index = $expected.index
                present = $same
                statsAvailable = $null -ne $counters
                rxBytes = $counters.ReceivedBytes
                txBytes = $counters.SentBytes
                rxDiscards = $counters.ReceivedDiscardedPackets
                txDiscards = $counters.OutboundDiscardedPackets
                rxErrors = $counters.ReceivedPacketErrors
                txErrors = $counters.OutboundPacketErrors
            }
        })
        $cpu = $null
        if ($SampleGuestCpu) {
            $cpuNow = [VpnPerformance.SystemCpu]::Read()
            $totalDelta = $cpuNow[1] - $cpuPrevious[1]
            if ($totalDelta -gt 0) {
                $idleDelta = $cpuNow[0] - $cpuPrevious[0]
                $cpu = 100.0 * ($totalDelta - $idleDelta) / $totalDelta
            }
            $cpuPrevious = $cpuNow
        }
        $tcpResent = $null
        if ($SampleTcpV4) {
            $tcpResent = [Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetTcpIPv4Statistics().SegmentsResent
        }
        $sample = [ordered]@{
            schema = 1
            utc = $start.ToString('O')
            elapsedSeconds = $clock.Elapsed.TotalSeconds
            collectionMs = ([DateTimeOffset]::UtcNow - $start).TotalMilliseconds
            role = $Role
            logicalProcessors = [Environment]::ProcessorCount
            guestCpuPercent = $cpu
            systemTcpV4SegmentsResent = $tcpResent
            processes = $procSamples
            interfaces = $interfaceSamples
        }
        $writer.WriteLine(($sample | ConvertTo-Json -Compress -Depth 6))
        $writer.Flush()
        # Skip missed periods if a system query took longer than the interval.
        $next = [int][Math]::Max($next, [Math]::Floor($clock.Elapsed.TotalSeconds / $IntervalSeconds) * $IntervalSeconds)
    }
} finally {
    $writer.Dispose()
}
