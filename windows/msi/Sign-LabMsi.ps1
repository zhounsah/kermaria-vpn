[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$BuildDirectory,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [Parameter(Mandatory)][ValidatePattern('^[0-9A-Fa-f]{40}$')][string]$CertificateThumbprint
)
$ErrorActionPreference = 'Stop'
$build = (Resolve-Path -LiteralPath $BuildDirectory).Path
$manifest = Get-Content -LiteralPath (Join-Path $build 'manifest.json') -Raw | ConvertFrom-Json
if ($manifest.scope -ne 'LAB_ONLY' -or $manifest.signed -ne $false -or $manifest.status -ne 'candidate_unqualified' -or [IO.Path]::GetFileName($manifest.msi) -ne $manifest.msi) { throw 'Manifeste source non conforme.' }
$source = Join-Path $build $manifest.msi
if ((Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash -ine $manifest.sha256) { throw 'Empreinte du MSI source incorrecte.' }
$cert = Get-Item -LiteralPath ('Cert:\CurrentUser\My\' + $CertificateThumbprint)
$ekus = @($cert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.37' } | ForEach-Object { $_.EnhancedKeyUsages | ForEach-Object { $_.Value } })
if (-not $cert.HasPrivateKey -or $cert.Subject -notmatch '^CN=Kermaria VPN MSI Signing LAB ONLY ' -or $cert.Issuer -ne $cert.Subject -or $cert.NotBefore -gt (Get-Date) -or $cert.NotAfter -le (Get-Date) -or '1.3.6.1.5.5.7.3.3' -notin $ekus) { throw 'Certificat LAB_ONLY de signature de code invalide.' }
$output = [IO.Path]::GetFullPath($OutputDirectory)
if (Test-Path -LiteralPath $output) { throw 'Répertoire de signature neuf requis.' }
New-Item -ItemType Directory -Path $output | Out-Null
$signedMsi = Join-Path $output $manifest.msi
Copy-Item -LiteralPath $source -Destination $signedMsi
$signed = Set-AuthenticodeSignature -LiteralPath $signedMsi -Certificate $cert -HashAlgorithm SHA256
if ($null -eq $signed.SignerCertificate -or $signed.SignerCertificate.Thumbprint -ine $cert.Thumbprint -or $signed.Status.ToString() -notin @('Valid','UnknownError')) { throw 'Signature absente, invalide ou signataire inattendu.' }
$publicCert = Join-Path $output 'Kermaria-VPN-MSI-Signing-LAB-ONLY.cer'
[IO.File]::WriteAllBytes($publicCert, $cert.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Cert))
$manifest | Add-Member -NotePropertyName unsigned_sha256 -NotePropertyValue $manifest.sha256
$manifest.sha256 = (Get-FileHash -LiteralPath $signedMsi -Algorithm SHA256).Hash.ToLowerInvariant()
$manifest.signed = $true
$manifest | Add-Member -NotePropertyName authenticode -NotePropertyValue ([ordered]@{
    scope = 'LAB_ONLY'; algorithm = 'SHA256'; certificate_file = [IO.Path]::GetFileName($publicCert)
    certificate_sha1_thumbprint = $cert.Thumbprint.ToLowerInvariant()
    certificate_sha256 = (Get-FileHash -LiteralPath $publicCert -Algorithm SHA256).Hash.ToLowerInvariant()
    certificate_not_after_utc = $cert.NotAfter.ToUniversalTime().ToString('o')
    timestamped = $false; host_status = $signed.Status.ToString(); host_status_message = $signed.StatusMessage
    vm_authenticode_verified = $false
})
$manifest | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath (Join-Path $output 'manifest.json') -Encoding utf8
