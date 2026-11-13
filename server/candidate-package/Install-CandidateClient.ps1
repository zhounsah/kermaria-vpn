param(
    [Parameter(Mandatory)][string]$BundleDirectory,
    [Parameter(Mandatory)][guid]$ExpectedMachineUuid,
    [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{40}$')][string]$TrustedCodeSignerThumbprint,
    [Parameter(Mandatory)][string]$LogDirectory
)
$common=Join-Path $PSScriptRoot 'Common.ps1'
$commonSignature=Get-AuthenticodeSignature -LiteralPath $common
if($commonSignature.Status -ne 'Valid' -or $commonSignature.SignerCertificate.Thumbprint -ne $TrustedCodeSignerThumbprint){throw 'Bibliothèque de configuration non approuvée.'}
. $common
$null=Assert-CandidateMachine $ExpectedMachineUuid
$manifest=Assert-CandidateBundle $BundleDirectory $TrustedCodeSignerThumbprint
if($manifest.role -ne 'client' -or $manifest.clientMsi -notmatch '^[A-Za-z0-9_.-]+\.msi$'){throw 'Paquet client non reconnu.'}
New-CandidatePrivate $LogDirectory
$msi=Join-Path $BundleDirectory $manifest.clientMsi
$sig=Get-AuthenticodeSignature -LiteralPath $msi
if($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Thumbprint -ne $TrustedCodeSignerThumbprint){throw 'MSI non approuvé.'}
Write-CandidateAudit (Join-Path $LogDirectory 'setup-audit.jsonl') 'client.install' 'begin'
$log=Join-Path $LogDirectory ('msi-install-'+[guid]::NewGuid().ToString('N')+'.log')
$process=Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\msiexec.exe') -ArgumentList @('/i',('"'+$msi+'"'),'/qn','/norestart','/L*v',('"'+$log+'"')) -Wait -PassThru -WindowStyle Hidden
$code=$process.ExitCode;$process.Dispose()
Write-CandidateAudit (Join-Path $LogDirectory 'setup-audit.jsonl') 'client.install' ('msi_exit_'+$code)
if($code -notin @(0,3010,1641)){throw "Installation MSI échouée, code $code ; journal conservé."}
Write-Output "MSI terminé, code $code. Enrôlement requis : CSR machine, certificat accepté sur sa clé, profil et updater protégés. Aucun tunnel démarré."
