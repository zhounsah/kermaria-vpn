param([Parameter(Mandatory)][string]$WorkDirectory,[Parameter(Mandatory)][string]$NugetPackages,[Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{40}$')][string]$ExpectedCommit)
$ErrorActionPreference='Stop'
# The supported edition path is TLS/CNG; the first preparatory archive is historical.
& (Join-Path $PSScriptRoot 'Build-Cng-Components.ps1') -WorkDirectory $WorkDirectory -NugetPackages $NugetPackages -ExpectedCommit $ExpectedCommit
