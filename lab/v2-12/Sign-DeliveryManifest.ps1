param(
    [Parameter(Mandatory)][string]$ManifestPath,
    [Parameter(Mandatory)][string]$CertificatePath,
    [Parameter(Mandatory)][string]$SignaturePath
)
$ErrorActionPreference='Stop'
if (Test-Path -LiteralPath $SignaturePath) { throw 'La signature de livraison existe déjà.' }
Add-Type -AssemblyName System.Security.Cryptography.Pkcs
$certificate=Get-Item -LiteralPath $CertificatePath
if (-not $certificate.HasPrivateKey) { throw 'Clé de signature indisponible.' }
$content=[Security.Cryptography.Pkcs.ContentInfo]::new([IO.File]::ReadAllBytes($ManifestPath))
$cms=[Security.Cryptography.Pkcs.SignedCms]::new($content,$true)
$signer=[Security.Cryptography.Pkcs.CmsSigner]::new($certificate)
$signer.IncludeOption=[Security.Cryptography.X509Certificates.X509IncludeOption]::EndCertOnly
$signer.DigestAlgorithm=[Security.Cryptography.Oid]::new('2.16.840.1.101.3.4.2.1')
$rsa=$null
try {
    if ($certificate.PublicKey.Oid.Value -eq '1.2.840.113549.1.1.1') {
        $rsa=[Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($certificate)
        $signer.PrivateKey=$rsa
        $signer.SignaturePadding=[Security.Cryptography.RSASignaturePadding]::Pkcs1
    }
    $cms.ComputeSignature($signer)
} finally { if ($null -ne $rsa) { $rsa.Dispose() } }
$encoded=$cms.Encode()
$verified=[Security.Cryptography.Pkcs.SignedCms]::new($content,$true)
$verified.Decode($encoded)
$verified.CheckSignature($true)
if ($verified.SignerInfos.Count -ne 1 -or $verified.SignerInfos[0].Certificate.Thumbprint -ne $certificate.Thumbprint) { throw 'Signataire de livraison différent.' }
[IO.File]::WriteAllBytes($SignaturePath,$encoded)
[pscustomobject]@{manifestSha256=(Get-FileHash -LiteralPath $ManifestPath).Hash;signatureSha256=(Get-FileHash -LiteralPath $SignaturePath).Hash;signer=$certificate.Thumbprint;cryptographicSignatureVerified=$true;trust='LAB_ONLY_PINNED_SIGNER';trustedTimestamp=$false}
