param(
    [Parameter(Mandatory)][string]$OutputDirectory,
    [Parameter(Mandatory)][string]$CertificatePath,
    [Parameter(Mandatory)][guid]$QualificationVmId,
    [Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9-]{1,15}$')][string]$MachineName,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$MsiSha256,
    [Parameter(Mandatory)][ValidatePattern('^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$')][string]$MsiVersion,
    [ValidateRange(1,119)][int]$ValidityMinutes=30
)
$ErrorActionPreference='Stop'
if ($QualificationVmId -eq [guid]::Empty -or $CertificatePath -notmatch '^Cert:\\(LocalMachine|CurrentUser)\\My\\[0-9A-Fa-f]+$') { throw 'VM ou certificat local explicite invalide' }
$directory=[IO.Path]::GetFullPath($OutputDirectory)
if (-not (Test-Path -LiteralPath $directory -PathType Container)) { throw 'Répertoire existant protégé requis' }
$payloadPath=Join-Path $directory 'offline-1641-policy.txt'; $signaturePath=Join-Path $directory 'offline-1641-policy.p7s'
if ((Test-Path -LiteralPath $payloadPath) -or (Test-Path -LiteralPath $signaturePath)) { throw 'Preuve existante : remplacement interdit' }
$cert=Get-Item -LiteralPath $CertificatePath
if (-not $cert.HasPrivateKey -or $cert.NotBefore.ToUniversalTime() -gt [DateTime]::UtcNow -or $cert.NotAfter.ToUniversalTime() -le [DateTime]::UtcNow) { throw 'Certificat de signature indisponible ou expiré' }
$now=[DateTimeOffset]::UtcNow
$text=@('KVP-V213-OFFLINE-1641-1','LAB_ONLY',$QualificationVmId.ToString('D'),$MachineName,$MsiSha256.ToUpperInvariant(),$MsiVersion,$now.AddMinutes(-1).ToString('O'),$now.AddMinutes($ValidityMinutes).ToString('O'),'') -join "`n"
$bytes=[Text.UTF8Encoding]::new($false).GetBytes($text)
Add-Type -AssemblyName System.Security
$content=New-Object Security.Cryptography.Pkcs.ContentInfo -ArgumentList (,$bytes)
$cms=New-Object Security.Cryptography.Pkcs.SignedCms -ArgumentList $content,$true
$signer=[Security.Cryptography.Pkcs.CmsSigner]::new($cert); $signer.IncludeOption=[Security.Cryptography.X509Certificates.X509IncludeOption]::EndCertOnly
$cms.ComputeSignature($signer); $signed=$cms.Encode(); $cms.CheckSignature($true)
foreach ($entry in @(@($payloadPath,$bytes),@($signaturePath,$signed))) {
    $file=[IO.FileStream]::new($entry[0],[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None,4096,[IO.FileOptions]::WriteThrough)
    try { $file.Write($entry[1],0,$entry[1].Length); $file.Flush($true) } finally { $file.Dispose() }
}
$hash=[Security.Cryptography.SHA256]::Create()
try { $pin=[BitConverter]::ToString($hash.ComputeHash($cert.RawData)).Replace('-','') } finally { $hash.Dispose() }
Write-Output "Politique LAB_ONLY créée ; SHA-256 public du signataire : $pin"
