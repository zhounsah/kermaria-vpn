#requires -Version 7.2
[CmdletBinding()]
param([ValidateSet('Check','ServerData','ClientData')][string]$Operation='Check',
 [Parameter(Mandatory)][string]$GuardExe,[Parameter(Mandatory)][string]$ReceiptPath,
 [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$ReceiptSha256,
 [Parameter(Mandatory)][string]$Package,[Parameter(Mandatory)][ValidateSet('server','client')][string]$Role)
$ErrorActionPreference='Stop'
# The host/VM identity evidence and explicit owner approval must pre-exist.
# No VM operation, authority, policy or receipt is created by this entry point.
$names=@{server='KVP-MCTRL-LAB';client='KVP-SPEED8-CLI'}
if($env:COMPUTERNAME -ine $names[$Role]){throw 'Exact isolated guest required; production target refused before file access'}
if([IO.Path]::GetFileName($GuardExe) -cne 'Kermaria.FirstQualification.exe'){throw 'Distinct qualification guard required'}
$signature=Get-AuthenticodeSignature -LiteralPath $GuardExe
if($signature.Status -ne 'Valid' -or $signature.SignerCertificate.GetCertHashString([Security.Cryptography.HashAlgorithmName]::SHA256) -cne 'C1F8B690188BE9E0AE5583E7168B4A30BA73CE5AB4873A2E754DEA60FF992CD4'){throw 'Qualification executable signature not approved'}
$verb=switch($Operation){Check{'--check'} ServerData{'--run-server'} ClientData{'--run-client'}}
& $GuardExe $verb --receipt $ReceiptPath --receipt-sha256 $ReceiptSha256 --package $Package --target $names[$Role] --edition $Role --version 1.0.0
if($LASTEXITCODE -ne 0){throw 'Qualification NO_GO; no production permission or data grant inferred'}
