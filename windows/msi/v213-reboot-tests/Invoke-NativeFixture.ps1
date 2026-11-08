param(
    [Parameter(Mandatory)][ValidateSet('3010','1641','observe')][string]$Scenario,
    [Parameter(Mandatory)][string]$ExpectedMachineName,
    [Parameter(Mandatory)][string]$EvidenceDirectory,
    [string]$MsiPath,
    [string]$ExpectedMsiSha256
)
$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSVersion.Major -lt 7 -or $env:KVPN_V213_NATIVE -cne 'LAB_ONLY') { throw 'PowerShell 7 et KVPN_V213_NATIVE=LAB_ONLY requis' }
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Administrateur requis' }
if ($env:COMPUTERNAME -cne $ExpectedMachineName -or [string]::IsNullOrWhiteSpace($ExpectedMachineName)) { throw 'Machine différente de la cible explicite' }
$machine = Get-CimInstance Win32_ComputerSystem
if ($machine.Manufacturer -notmatch 'Microsoft' -or $machine.Model -notmatch 'Virtual Machine') { throw 'VM Hyper-V requise' }
if (@(Get-NetAdapter | Where-Object Status -eq 'Up').Count -ne 0) { throw 'Déconnecter toutes les interfaces réseau de la VM' }
$dir = [IO.Path]::GetFullPath($EvidenceDirectory)
if (-not [IO.Path]::IsPathFullyQualified($dir) -or $dir.StartsWith('\\') -or -not (Test-Path -LiteralPath $dir -PathType Container)) { throw 'Répertoire de preuve local existant requis' }
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class V213Boot {
    [StructLayout(LayoutKind.Sequential)] public struct Boot { public Guid Id; public int Firmware; public ulong Flags; }
    [DllImport("ntdll.dll")] static extern int NtQuerySystemInformation(int kind, out Boot data, int size, out int returned);
    public static Guid Current() { Boot b; int n; int size = Marshal.SizeOf<Boot>();
        if (NtQuerySystemInformation(90, out b, size, out n) != 0 || n < size || b.Id == Guid.Empty) throw new InvalidOperationException("Identité de boot indisponible"); return b.Id; }
}
'@
function Write-NewJson([string]$name, [object]$value) {
    $path = Join-Path $dir $name
    $bytes = [Text.Encoding]::UTF8.GetBytes(($value | ConvertTo-Json -Compress))
    $file = [IO.FileStream]::new($path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None, 4096, [IO.FileOptions]::WriteThrough)
    try { $file.Write($bytes, 0, $bytes.Length); $file.Flush($true) } finally { $file.Dispose() }
}
if ($Scenario -eq 'observe') {
    $priorPath = Join-Path $dir 'before.json'
    $prior = Get-Content -LiteralPath $priorPath -Raw | ConvertFrom-Json
    $boot = [V213Boot]::Current().ToString('D')
    if ($prior.machine -cne $ExpectedMachineName -or $prior.bootId -eq $boot) { throw 'Boot antérieur absent ou boot inchangé' }
    Write-NewJson 'after.json' ([ordered]@{ schema='v213-native-boot-observation-v1'; machine=$env:COMPUTERNAME; beforeBootId=$prior.bootId; afterBootId=$boot; utc=[DateTimeOffset]::UtcNow.ToString('O') })
    return
}
if (-not $MsiPath -or $ExpectedMsiSha256 -notmatch '^[0-9a-fA-F]{64}$') { throw 'MSI local et SHA-256 explicites requis' }
$msi = [IO.Path]::GetFullPath($MsiPath)
if ($msi.StartsWith('\\') -or -not (Test-Path -LiteralPath $msi -PathType Leaf) -or (Get-FileHash -LiteralPath $msi -Algorithm SHA256).Hash -cne $ExpectedMsiSha256.ToUpperInvariant()) { throw 'MSI absent ou hash différent' }
$boot = [V213Boot]::Current().ToString('D')
$log = Join-Path $dir 'msi.log'
if (Test-Path -LiteralPath $log) { throw 'Journal existant' }
Write-NewJson 'before.json' ([ordered]@{ schema='v213-native-fixture-before-v1'; scenario=$Scenario; machine=$env:COMPUTERNAME; bootId=$boot; msiSha256=$ExpectedMsiSha256.ToUpperInvariant(); utc=[DateTimeOffset]::UtcNow.ToString('O') })
$start = [Diagnostics.ProcessStartInfo]::new((Join-Path $env:SystemRoot 'System32\msiexec.exe'))
$start.UseShellExecute = $false; $start.CreateNoWindow = $true
foreach ($arg in @('/i', $msi, '/qn')) { [void]$start.ArgumentList.Add($arg) }
if ($Scenario -eq '3010') { [void]$start.ArgumentList.Add('/norestart') }
foreach ($arg in @('/L*v', $log)) { [void]$start.ArgumentList.Add($arg) }
$process = [Diagnostics.Process]::Start($start)
if ($null -eq $process) { throw 'Lancement MSI indisponible' }
try { $process.WaitForExit(); Write-NewJson 'exit.json' ([ordered]@{ exitCode=$process.ExitCode; utc=[DateTimeOffset]::UtcNow.ToString('O') }) } finally { $process.Dispose() }
