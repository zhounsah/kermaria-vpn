#requires -Version 7.2
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Initialize', 'Issue')][string]$Operation,
    [Parameter(Mandatory)][string]$PkiExecutable,
    [Parameter(Mandatory)][string]$AuthorityDirectory,
    [Parameter(Mandatory)][string]$AuthorityKeyName,
    [string]$CsrPath,
    [ValidateRange(1, 180)][int]$CertificateDays = 30,
    [ValidateRange(1, 720)][int]$CrlHours = 72
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'An elevated administrator session is required.'
}
$exe = (Get-Item -LiteralPath $PkiExecutable -ErrorAction Stop).FullName
$directory = Get-Item -LiteralPath $AuthorityDirectory -ErrorAction Stop
if (-not $directory.PSIsContainer -or $directory.Attributes.HasFlag([IO.FileAttributes]::ReparsePoint)) {
    throw 'A protected, existing authority directory is required.'
}
$repo = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..')).TrimEnd('\') + '\'
$base = [IO.Path]::GetFullPath($directory.FullName).TrimEnd('\')
if (($base + '\').StartsWith($repo, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Authority state must be outside the repository.'
}
for ($parent = $directory; $null -ne $parent; $parent = $parent.Parent) {
    if ($parent.Attributes.HasFlag([IO.FileAttributes]::ReparsePoint)) { throw 'Reparse points in the authority path are not supported.' }
}
$acl = Get-Acl -LiteralPath $base
$trusted = @('S-1-5-18', 'S-1-5-32-544', $identity.User.Value)
$owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
$rules = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))
if (-not $acl.AreAccessRulesProtected -or $owner -notin $trusted -or
    @($rules | Where-Object { $_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin $trusted }).Count -ne 0) {
    throw 'Directory ACL must be protected and allow only SYSTEM, administrators and the current identity.'
}
if ([string]::IsNullOrWhiteSpace($AuthorityKeyName)) { throw 'A unique authority key name is required.' }
$root = Join-Path $base 'p0-root.der'
$state = Join-Path $base 'p0-authority.json'
$crl = Join-Path $base 'p0.crl'
$url = 'http://192.0.2.1:8085/p0.crl'
function Invoke-Pki([string[]]$Arguments) {
    & $exe @Arguments
    if ($LASTEXITCODE -ne 0) { throw "PKI operation failed with exit code $LASTEXITCODE. Inspect retained state before retrying." }
}
function New-OperationId { [guid]::NewGuid().ToString('D') }

if ($Operation -eq 'Initialize') {
    if (@($root, $state, $crl, (Join-Path $base 'p0-init-audit.jsonl')) | Where-Object { Test-Path -LiteralPath $_ }) {
        throw 'Authority artifacts already exist. Inspect them before continuing.'
    }
    Invoke-Pki @('init', '--profile', 'PREPRODUCTION_CANDIDATE', '--key-name', $AuthorityKeyName,
        '--cn', 'Kermaria SSL P0 Test CA', '--days', '365', '--out', $root,
        '--audit-out', (Join-Path $base 'p0-init-audit.jsonl'), '--operation-id', (New-OperationId))
    $pin = (Get-FileHash -LiteralPath $root -Algorithm SHA256).Hash
    Invoke-Pki @('configure', '--profile', 'PREPRODUCTION_CANDIDATE', '--state', $state,
        '--issuer-sha256', $pin, '--crl-path', $crl, '--crl-url', $url,
        '--crl-hours', $CrlHours.ToString(), '--operation-id', (New-OperationId))
    Invoke-Pki @('renew', '--state', $state, '--operation-id', (New-OperationId))
} else {
    if (-not $CsrPath) { throw 'CsrPath is required for Issue.' }
    $csr = (Get-Item -LiteralPath $CsrPath -ErrorAction Stop).FullName
    $certificate = Join-Path $base 'p0-server.pem'
    if (Test-Path -LiteralPath $certificate) { throw 'Certificate already exists; no overwrite.' }
    $pin = (Get-FileHash -LiteralPath $root -Algorithm SHA256).Hash
    Invoke-Pki @('verify-crl', '--issuer', $root, '--issuer-sha256', $pin, '--crl', $crl)
    Invoke-Pki @('issue', '--state', $state, '--operation-id', (New-OperationId), '--csr', $csr,
        '--out', $certificate, '--kind', 'server', '--subject-cn', 'vpn.ssl-p0.test',
        '--sans', 'vpn.ssl-p0.test', '--days', $CertificateDays.ToString())
}
Invoke-Pki @('verify-crl', '--issuer', $root, '--issuer-sha256', $pin, '--crl', $crl)
Write-Output "Public CA SHA-256: $pin"
Write-Output "Public CRL: $crl"
if ($Operation -eq 'Issue') { Write-Output "Public server certificate: $certificate" }
