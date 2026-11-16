#requires -Version 7.2
[CmdletBinding()]
param(
    [ValidateSet('Validate','Install')][string]$Operation = 'Validate',
    [Parameter(Mandatory)][ValidatePattern('(?-i)^[a-f0-9]{40}$')][string]$ExpectedCommit,
    [Parameter(Mandatory)][ValidatePattern('^[a-fA-F0-9]{64}$')][string]$ExpectedBundleSha256,
    [Parameter(Mandatory)][ValidatePattern('^[a-fA-F0-9]{64}$')][string]$ExpectedSignerCertificateSha256,
    [Parameter(Mandatory)][ValidatePattern('^[a-fA-F0-9]{64}$')][string]$ExpectedApprovalSha256,
    [Parameter(Mandatory)][string]$InputHashesFile,
    [Parameter(Mandatory)][ValidatePattern('^[a-fA-F0-9]{64}$')][string]$InputHashesSha256
)
$ErrorActionPreference = 'Stop'
$env:PSModulePath = Join-Path $PSHOME 'Modules'
if (-not $IsWindows -or -not [Environment]::Is64BitProcess -or
    [Environment]::MachineName -ine 'KVP-MCTRL-LAB' -or
    (Get-CimInstance Win32_ComputerSystemProduct -ErrorAction Stop).UUID -ine '28a326a2-2bb1-4480-899e-71825c2b9405') {
    throw 'Exact x64 LAB controller identity required'
}
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Elevated administrator required' }
$root = 'C:\LAB_ONLY\empty-server-20261116'
$inputDir = Join-Path $root 'input'
$release = Join-Path $root 'release'
$data = Join-Path $root 'data'
$bundle = Join-Path $inputDir 'server.zip'
$approval = Join-Path $inputDir 'owner-approval.json'
$installer = Join-Path $inputDir 'install\Install-EmptyServer.ps1'
if (-not [IO.Path]::IsPathFullyQualified($InputHashesFile) -or $InputHashesFile.StartsWith('\\')) { throw 'Local absolute input hashes path required' }
$InputHashesFile = [IO.Path]::GetFullPath($InputHashesFile)
if (-not $InputHashesFile.StartsWith($inputDir + '\', [StringComparison]::OrdinalIgnoreCase)) { throw 'Input hashes file must be inside LAB input directory' }
foreach ($path in @($root,$inputDir,(Join-Path $inputDir 'install'),$bundle,$approval,$installer,$InputHashesFile)) {
    $item = Get-Item -LiteralPath $path -Force -ErrorAction Stop
    do {
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw "Reparse point refused: $($item.FullName)" }
        $parent = [IO.Path]::GetDirectoryName($item.FullName)
        $item = if ($parent) { Get-Item -LiteralPath $parent -Force -ErrorAction Stop } else { $null }
    } while ($null -ne $item)
}
$expected = @{ $bundle = $ExpectedBundleSha256; $approval = $ExpectedApprovalSha256 }
$hashBytes = [IO.File]::ReadAllBytes($InputHashesFile)
if ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($hashBytes)) -ine $InputHashesSha256) { throw 'Input hashes file digest mismatch' }
$hashes = [Text.Encoding]::UTF8.GetString($hashBytes) | ConvertFrom-Json -AsHashtable -ErrorAction Stop
if ($hashes -isnot [System.Collections.IDictionary] -or $hashes.Count -ne 1 -or -not $hashes.Contains('files') -or $hashes.files -isnot [array] -or $hashes.files.Count -notin @(4,5)) { throw 'Expected four or five script hashes' }
$required = @('install/Install-EmptyServer.ps1','install/ManagementEndpoint.ps1','install/Verify-ProductionBundle.ps1','install/ArchiveIntegrity.ps1')
$allowed = @($required) + 'install/WindowsScm.ps1'
$seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($file in $hashes.files) {
    if ($file -isnot [System.Collections.IDictionary] -or $file.Count -ne 2 -or -not $file.Contains('path') -or -not $file.Contains('sha256') -or
        $file.path -isnot [string] -or $file.sha256 -isnot [string] -or $file.sha256 -notmatch '^[a-fA-F0-9]{64}$' -or
        $file.path -cnotin $allowed -or -not $seen.Add($file.path)) { throw 'Invalid, duplicate or unexpected script hash entry' }
    $path = Join-Path $inputDir $file.path
    $item = Get-Item -LiteralPath $path -Force -ErrorAction Stop
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or $item.PSIsContainer) { throw 'Script must be a regular file' }
    $expected[$path] = $file.sha256
}
foreach ($path in $required) { if (-not $seen.Contains($path)) { throw "Required script hash missing: $path" } }
foreach ($entry in $expected.GetEnumerator()) {
    if ((Get-FileHash -LiteralPath $entry.Key -Algorithm SHA256).Hash -ine $entry.Value) { throw "Input hash mismatch: $($entry.Key)" }
}
function Assert-FreshState {
    if (Get-CimInstance Win32_Service -Filter "Name='KermariaVpnServerManagement'" -ErrorAction Stop) { throw 'Management service already exists' }
    if ((Test-Path -LiteralPath $release) -or (Test-Path -LiteralPath $data)) { throw 'Release or data already exists' }
    if (@([Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners() | Where-Object Port -eq 18081).Count) { throw 'Management port already in use' }
}
$options = @{
    Bundle = $bundle
    ExpectedCommit = $ExpectedCommit
    ExpectedSignerCertificateSha256 = $ExpectedSignerCertificateSha256
    OwnerApproval = $approval
    OwnerApprovalSha256 = $ExpectedApprovalSha256
    ReleaseDirectory = $release
    DataDirectory = $data
    ManagementUrl = 'http://127.0.0.1:18081'
}
Assert-FreshState
& $installer -Operation Validate @options
if ($Operation -eq 'Install') {
    Assert-FreshState
    & $installer -Operation Install @options
}
