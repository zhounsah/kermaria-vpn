param(
    [Parameter(Mandatory=$true)][ValidateSet('LAB_ONLY')][string]$Scope,
    [string]$Executable=(Join-Path $env:ProgramFiles 'OpenVPN\bin\openvpn.exe'),
    [ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$ExpectedSha256
)
$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot 'CommunityInventory.psm1') -Force -ErrorAction Stop
$arguments=@{Scope=$Scope;Executable=$Executable}
if($ExpectedSha256){$arguments.ExpectedSha256=$ExpectedSha256}
Get-KvpOpenVpnWindowsInventory @arguments | ConvertTo-Json -Depth 8
