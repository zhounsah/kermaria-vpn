param(
    [Parameter(Mandatory)][string]$BundleDirectory,
    [Parameter(Mandatory)][string]$DataRoot,
    [Parameter(Mandatory)][guid]$ExpectedMachineUuid,
    [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{40}$')][string]$TrustedCodeSignerThumbprint,
    [Parameter(Mandatory)][switch]$MaintenanceConfirmed
)
$common=Join-Path $PSScriptRoot 'Common.ps1'
$signature=Get-AuthenticodeSignature -LiteralPath $common
if($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Thumbprint -ne $TrustedCodeSignerThumbprint){throw 'Bibliothèque de configuration non approuvée.'}
. $common
$null=Assert-CandidateMachine $ExpectedMachineUuid
$null=Assert-CandidateBundle $BundleDirectory $TrustedCodeSignerThumbprint
if(-not $MaintenanceConfirmed){throw 'Fenêtre de maintenance requise.'}
Assert-CandidatePrivate $DataRoot
$owner=Read-CandidateJson (Join-Path $DataRoot 'owner.json')
if($owner.schema -ne 'kermaria-candidate-owner-v1' -or $owner.scope -ne 'PREPRODUCTION_CANDIDATE' -or [guid]$owner.machineUuid -ne $ExpectedMachineUuid){throw 'Propriété candidate non établie.'}
$program=Join-Path $env:ProgramFiles 'KermariaVPN'
$expected=@{apiProgram=(Join-Path $program 'ControlApiCandidate');crlProgram=(Join-Path $program 'CrlCandidate');pkiProgram=(Join-Path $program 'PkiCandidate')}
foreach($key in $expected.Keys){if($owner.$key -cne $expected[$key]){throw 'Racine de retrait inattendue.'};Assert-CandidatePrivate $expected[$key]}
Assert-CandidateModule $owner.apiProgram (Join-Path $BundleDirectory 'api')
Assert-CandidateModule $owner.crlProgram (Join-Path $BundleDirectory 'crl')
Assert-CandidateModule $owner.pkiProgram (Join-Path $BundleDirectory 'pki')
foreach($pair in @(@('KermariaVpnControlApiCandidate',$owner.apiImage),@('KermariaVpnCrlCandidate',$owner.crlImage))) {
    $service=Get-CimInstance Win32_Service -Filter ("Name='"+$pair[0]+"'")
    if(-not $service -or $service.StartName -ne 'LocalSystem' -or $service.PathName -cne $pair[1]){throw 'Propriété SCM non confirmée.'}
}
$audit=Join-Path $DataRoot 'setup-audit.jsonl';Write-CandidateAudit $audit 'server.uninstall' 'begin'
Stop-Service KermariaVpnControlApiCandidate
& (Join-Path $BundleDirectory 'quic\Uninstall.ps1') -LogPath (Join-Path $DataRoot ('quic-uninstall-'+[guid]::NewGuid().ToString('N')+'.jsonl'))
Stop-Service KermariaVpnCrlCandidate
foreach($name in @('KermariaVpnControlApiCandidate','KermariaVpnCrlCandidate')) {
    $service=Get-Service -Name $name;$service.WaitForStatus('Stopped',[TimeSpan]::FromSeconds(40));$service.Dispose()
    & sc.exe delete $name|Out-Null
    if($LASTEXITCODE -ne 0 -or (Get-CimInstance Win32_Service -Filter "Name='$name'")){throw 'Retrait SCM non confirmé ; programmes conservés.'}
}
foreach($path in $expected.Values){Assert-CandidateTree $path;Assert-CandidatePrivate $path}
foreach($path in $expected.Values){Remove-Item -LiteralPath $path -Recurse -Force -ErrorAction Stop}
Write-CandidateAudit $audit 'server.uninstall' 'program_removed_data_preserved'
Write-Output 'Services et programmes candidats retirés ; données, identités et audit conservés.'
