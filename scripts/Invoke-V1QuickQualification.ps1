#requires -Version 7.0
<#
.SYNOPSIS
Runs bounded local checks from prebuilt artifacts without building or restoring.
.DESCRIPTION
Writes report.json in a unique .tmp/v1-quick-* directory and removes its fixture.
FixtureMode tests the supervisor only. Prebuilt tests do not prove current sources.
#>
[CmdletBinding()]
param(
    [ValidateRange(15, 570)][int]$GlobalTimeoutSeconds = 540,
    [ValidateRange(1, 480)][int]$CheckTimeoutSeconds = 120,
    [ValidateSet('None', 'Pass', 'Fail', 'Timeout')][string]$FixtureMode = 'None'
)
$ErrorActionPreference = 'Stop'
if (-not $IsWindows) { throw 'Windows is required for process job isolation.' }
$root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$runDirectory = Join-Path $root ('.tmp/v1-quick-' + [guid]::NewGuid().ToString('N'))
$fixtureDirectory = Join-Path $runDirectory 'fixture'
$reportPath = Join-Path $runDirectory 'report.json'
$clock = [Diagnostics.Stopwatch]::StartNew()
$started = [DateTimeOffset]::UtcNow
$checks = [Collections.Generic.List[object]]::new()
$cleanupStatus = 'PASS'
$supervisorStatus = 'PASS'
New-Item -ItemType Directory -Path $runDirectory | Out-Null
try {
    # A kill-on-close job contains descendants even if their parent exits first.
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class V1QuickJob {
    [StructLayout(LayoutKind.Sequential)] public struct BASIC_LIMIT { public long A, B; public uint Flags; public UIntPtr Min, Max; public uint Active; public UIntPtr Affinity; public uint Priority, Scheduling; }
    [StructLayout(LayoutKind.Sequential)] public struct IO_COUNTERS { public ulong A, B, C, D, E, F; }
    [StructLayout(LayoutKind.Sequential)] public struct EXTENDED_LIMIT { public BASIC_LIMIT Basic; public IO_COUNTERS IO; public UIntPtr ProcessMemory, JobMemory, PeakProcess, PeakJob; }
    [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)] static extern IntPtr CreateJobObject(IntPtr a, string n);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool SetInformationJobObject(IntPtr job, int cls, ref EXTENDED_LIMIT info, uint len);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);
    [DllImport("kernel32.dll", SetLastError=true)] public static extern bool CloseHandle(IntPtr h);
    public static IntPtr Create() { var h=CreateJobObject(IntPtr.Zero,null); if(h==IntPtr.Zero) throw new System.ComponentModel.Win32Exception(); var i=new EXTENDED_LIMIT(); i.Basic.Flags=0x2000; if(!SetInformationJobObject(h,9,ref i,(uint)Marshal.SizeOf(i))) { CloseHandle(h); throw new System.ComponentModel.Win32Exception(); } return h; }
    public static void Assign(IntPtr job, IntPtr process) { if(!AssignProcessToJobObject(job,process)) throw new System.ComponentModel.Win32Exception(); }
}
'@
    # Wait for the supervisor before starting the test. The actual test and
    # any descendants inherit the job even if the launcher exits first.
    $launchCommand = @'
$ErrorActionPreference = 'Stop'
if ([Console]::ReadLine() -ne 'run') { exit 2 }
$json = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($env:KVP_QUICK_TEST))
$launch = ConvertFrom-Json -InputObject $json
$testArguments = @($launch.arguments)
& $launch.executable @testArguments
exit $LASTEXITCODE
'@
    $encodedLaunch = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($launchCommand))
    $powerShell = (Get-Process -Id $PID).Path

    function Invoke-Check([string]$name, [string]$scope, [string]$executable, [string[]]$arguments, [string]$commandDescription, [string]$artifactPath) {
        $item = [ordered]@{ name=$name; scope=$scope; status='NOT_RUN'; command=$commandDescription; durationSeconds=0; exitCode=$null; reason=$null }
        $checks.Add($item)
        $available = [Math]::Floor($GlobalTimeoutSeconds - 10 - $clock.Elapsed.TotalSeconds)
        if ($available -lt 1) { $item.reason='global_budget_reserved'; return }
        if (-not $executable -or -not (Test-Path -LiteralPath $executable -PathType Leaf) -or
            ($artifactPath -and -not (Test-Path -LiteralPath $artifactPath -PathType Leaf))) {
            $item.status='BLOCKED_EXTERNAL'; $item.reason='dependency_or_prebuilt_missing'; return
        }
        $limit = [int][Math]::Min($CheckTimeoutSeconds, $available)
        $watch = [Diagnostics.Stopwatch]::StartNew()
        $process = $null; $job = [IntPtr]::Zero
        try {
            if ($artifactPath) { $item.artifactSha256 = (Get-FileHash -LiteralPath $artifactPath -Algorithm SHA256).Hash }
            $job = [V1QuickJob]::Create()
            $info = [Diagnostics.ProcessStartInfo]::new()
            $info.FileName = $powerShell; $info.WorkingDirectory = $root; $info.UseShellExecute = $false
            $info.RedirectStandardOutput = $true; $info.RedirectStandardError = $true; $info.CreateNoWindow = $true
            $info.RedirectStandardInput = $true
            $descriptor = @{ executable=$executable; arguments=@($arguments) } | ConvertTo-Json -Compress
            $info.Environment['KVP_QUICK_TEST'] = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($descriptor))
            foreach ($arg in @('-NoProfile', '-NonInteractive', '-EncodedCommand', $encodedLaunch)) { $info.ArgumentList.Add($arg) }
            $process = [Diagnostics.Process]::new(); $process.StartInfo = $info
            if (-not $process.Start()) { throw 'Process start failed' }
            try { [V1QuickJob]::Assign($job, $process.Handle) } catch { try { $process.Kill($true) } catch {} ; throw }
            # Drain without retaining process output, which may contain secrets.
            $stdout = $process.StandardOutput.BaseStream.CopyToAsync([IO.Stream]::Null)
            $stderr = $process.StandardError.BaseStream.CopyToAsync([IO.Stream]::Null)
            $process.StandardInput.WriteLine('run')
            $process.StandardInput.Close()
            $wait = [Math]::Max(0, ($limit * 1000) - [Math]::Ceiling($watch.Elapsed.TotalMilliseconds))
            if ($process.WaitForExit([int]$wait)) {
                $item.exitCode = $process.ExitCode
                $item.status = if ($process.ExitCode -eq 0) { 'PASS' } else { 'FAIL' }
            } else { $item.status='TIMEOUT'; $item.reason='deadline_exceeded' }
        } catch { $item.status='FAIL'; $item.reason='process_or_supervisor_error' }
        finally {
            if ($job -ne [IntPtr]::Zero) { if (-not [V1QuickJob]::CloseHandle($job)) { $item.status='FAIL'; $item.reason='job_cleanup_failed' } }
            if ($process) { $process.Dispose() }
            $item.durationSeconds = [Math]::Round($watch.Elapsed.TotalSeconds, 3)
        }
    }
    New-Item -ItemType Directory -Path $fixtureDirectory | Out-Null
    if ($FixtureMode -ne 'None') {
        $fixtureCommand = switch ($FixtureMode) { Pass { 'exit 0' } Fail { 'exit 7' } Timeout { 'Start-Process -WindowStyle Hidden -FilePath (Get-Process -Id $PID).Path -ArgumentList @("-NoProfile","-Command","Start-Sleep -Seconds 61 # V1QuickChildFixture") | Out-Null; Start-Sleep -Seconds 60' } }
        Invoke-Check 'supervisor-fixture' 'SIMULATED' $powerShell @('-NoProfile','-NonInteractive','-Command',$fixtureCommand) ('pwsh controlled fixture: ' + $FixtureMode)
    } else {
        $dotnet = Get-Command dotnet -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        $managedChecks = @(
            @{
                Name = 'commercial-http-prebuilt'
                Dll = 'server/control-api/Kermaria.Commercial.Tests/bin/Release/net10.0/Tests.dll'
                Arguments = @($fixtureDirectory)
                Description = 'dotnet Tests.dll <temporary-fixture>'
            },
            @{
                Name = 'client-protocol-selection-prebuilt'
                Dll = 'windows/client/Kermaria.Agent.Tests/bin/Release/net10.0-windows/Kermaria.Agent.Tests.dll'
                Arguments = @('--protocol-selection')
                Description = 'dotnet Kermaria.Agent.Tests.dll --protocol-selection'
            },
            @{
                Name = 'ingress-prebuilt'
                Dll = 'server/tcp-ingress/TcpIngress.Tests/bin/Release/net10.0/TcpIngress.Tests.dll'
                Arguments = @()
                Description = 'dotnet TcpIngress.Tests.dll'
            }
        )
        foreach ($check in $managedChecks) {
            $dll = Join-Path $root $check.Dll
            Invoke-Check $check.Name 'INTEGRATION' $dotnet.Source @($dll; $check.Arguments) $check.Description $dll
        }
    }
} catch { $supervisorStatus='FAIL' }
finally {
    try {
        if (Test-Path -LiteralPath $fixtureDirectory) {
            $fixture = Get-Item -LiteralPath $fixtureDirectory
            if ($fixture.Parent.FullName -ne $runDirectory -or $fixture.Name -ne 'fixture' -or
                ($fixture.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Unexpected fixture location' }
            Remove-Item -LiteralPath $fixture.FullName -Recurse -Force
        }
    } catch { $cleanupStatus='FAIL'; $supervisorStatus='FAIL' }
    $statuses = @($checks | ForEach-Object { $_.status })
    $overall = if ($supervisorStatus -eq 'FAIL' -or $statuses -contains 'FAIL') { 'FAIL' } elseif ($statuses -contains 'TIMEOUT') { 'TIMEOUT' } elseif ($statuses -contains 'BLOCKED_EXTERNAL') { 'BLOCKED_EXTERNAL' } elseif ($statuses.Count -eq 0 -or $statuses -contains 'NOT_RUN') { 'NOT_RUN' } else { 'PASS' }
    $report = [ordered]@{ schema='kermaria-v1-quick-qualification-v1'; startedUtc=$started.ToString('o'); finishedUtc=[DateTimeOffset]::UtcNow.ToString('o'); durationSeconds=[Math]::Round($clock.Elapsed.TotalSeconds,3); globalTimeoutSeconds=$GlobalTimeoutSeconds; cleanupReserveSeconds=10; status=$overall; cleanup=$cleanupStatus; buildProvenance='prebuilt; source revision and freshness unverified'; productionQualification='NOT_RUN'; checks=@($checks.ToArray()); matrix11_1=@{scope='REAL_ENVIRONMENT';status='NOT_RUN';reason='outside local quick supervisor'} }
    $json = $report | ConvertTo-Json -Depth 8
    [IO.File]::WriteAllText($reportPath, $json, [Text.UTF8Encoding]::new($false))
}
Write-Output "Report: $reportPath"
Write-Output "Status: $overall"
if ($overall -eq 'PASS') { exit 0 } else { exit 1 }
