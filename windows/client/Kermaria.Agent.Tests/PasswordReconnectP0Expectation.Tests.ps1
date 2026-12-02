#requires -Version 7.2
$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '../../..')).Path
$file=Join-Path $root 'lab/ssl-vpn-p0/Invoke-P0ClientService.ps1'
$tokens=$null; $errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($file,[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'P0 script syntax invalid'}
$function=$ast.Find({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Assert-P0AdmissionDenied'},$true)
if($null -eq $function){throw 'P0 denial verifier absent'}
. ([scriptblock]::Create($function.Extent.Text))
function Expect([string]$version,[string]$reason,[string]$message){
 $fixture=[pscustomobject]@{version=$version;operationResult='accepted';state='Faulted';transport=$null;session=[pscustomobject]@{DisconnectReason=$reason}}
 try { Assert-P0AdmissionDenied $fixture; throw 'Ambiguous status was accepted as an admission denial' }
 catch { if($_.Exception.Message -notlike "*$message*"){throw} }
}
Expect '1.0.16' 'authorization_denied_or_revoked' 'statut historique ambigu'
Expect '1.0.17' 'authentication_or_security_failure' 'échec TLS ou authentification non distingué'
Expect '1.0.17' 'access_denied' "aucun refus d’admission distinct"
Expect 'unknown' 'authentication_or_security_failure' 'Version client inconnue'
Write-Output 'PASS P0 version-aware ambiguous failures remain inconclusive without admission evidence'
