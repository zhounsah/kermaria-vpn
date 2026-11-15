#requires -Version 7.2
[CmdletBinding()]
param([ValidateSet('Validate','Install','Resume','Rollback')][string]$Operation='Validate',
    [Parameter(Mandatory)][string]$SpecPath,[Parameter(Mandatory)][string]$ReceiptPath,
    [Parameter(Mandatory)][string]$ReceiptSha256,[Parameter(Mandatory)][string]$Bundle,
    [Parameter(Mandatory)][string]$ExpectedCommit,[Parameter(Mandatory)][string]$JournalPath,[switch]$StartServices)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'ServerInstallation.ps1')
Invoke-KvpServerInstallation @PSBoundParameters
