[CmdletBinding()]
param([Parameter(Mandatory)][string]$EvidenceDirectory)
$ErrorActionPreference='Stop'
$root=(Resolve-Path $EvidenceDirectory).Path
$run=Join-Path $root 'password-reconnect-native-dad24c3c'
if(Test-Path -LiteralPath $run){throw 'Répertoire de recette existant ; aucun rejeu.'}
New-Item -ItemType Directory -Path $run | Out-Null
Copy-Item -LiteralPath '.tmp/ssl-lead/receipts/vm-created-CLIENT.json' -Destination $run
Copy-Item -LiteralPath (Join-Path $root 'password-reconnect-component-staged.json') -Destination $run
$phase='apply';$failure=$null;$transportFailure=$null;$restoreFailure=$null
try {
    & (Join-Path $PSScriptRoot 'Invoke-P0ReconnectComponent.ps1') -EvidenceDirectory $root -Action Apply
    $phase='connect'
    & (Join-Path $PSScriptRoot 'Invoke-P0ClientService.ps1') -EvidenceDirectory $run -Action Connect -CredentialVariant Rotated -ExpectedProfileHash '06933B8243B12883CA5F9DF68EC7A99B4101B09C21B6C1742CD667438DA10F20'
    $phase='transport_cut_and_reconnect'
    & (Join-Path $PSScriptRoot 'Test-P0PasswordReconnect.ps1') -EvidenceDirectory $run
    $phase='test_completed'
}catch{$failure=[pscustomobject]@{phase=$phase;type=$_.Exception.GetType().FullName}}
finally {
    try { & (Join-Path $PSScriptRoot 'Restore-P0ReconnectTransport.ps1') -EvidenceDirectory $root }
    catch { $transportFailure=[pscustomobject]@{type=$_.Exception.GetType().FullName} }
    try { & (Join-Path $PSScriptRoot 'Invoke-P0ReconnectComponent.ps1') -EvidenceDirectory $root -Action Restore }
    catch { $restoreFailure=[pscustomobject]@{type=$_.Exception.GetType().FullName} }
}
$summary=[pscustomobject]@{utc=[DateTimeOffset]::UtcNow.ToString('o');phase=$phase;testFailure=$failure;transportRestoreFailure=$transportFailure;componentRestoreFailure=$restoreFailure;revocationTest='not_run_no_server_mutation_authorized'}
$summary|ConvertTo-Json -Depth 8|Set-Content -LiteralPath (Join-Path $run 'summary.json') -Encoding utf8
$summary|ConvertTo-Json -Depth 8
if($failure -or $transportFailure -or $restoreFailure){throw 'Recette ou retour arrière non confirmé ; consulter les preuves et ne pas rejouer.'}
