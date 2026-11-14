param([Parameter(Mandatory)][string]$WorkDirectory,[Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{40}$')][string]$ExpectedCommit)
$ErrorActionPreference='Stop'
& (Join-Path $PSScriptRoot 'Build-Cng-Bundle.ps1') -WorkDirectory $WorkDirectory -ExpectedCommit $ExpectedCommit
