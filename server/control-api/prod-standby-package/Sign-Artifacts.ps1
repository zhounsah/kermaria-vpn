param(
    [Parameter(Mandatory=$true)][string] $CertificatePath,
    [Parameter(Mandatory=$true)][string[]] $ArtifactPath,
    [string] $TimestampServer
)
. (Join-Path $PSScriptRoot 'Common.ps1')
if ($CertificatePath -notmatch '^Cert:\\(CurrentUser|LocalMachine)\\My\\[A-Fa-f0-9]{40}$') { throw 'Indiquer un certificat explicite du magasin personnel Windows.' }
$cert = Get-Item -LiteralPath $CertificatePath -ErrorAction Stop
if (-not $cert.HasPrivateKey -or $cert.NotBefore -gt (Get-Date) -or $cert.NotAfter -lt (Get-Date)) { throw 'Certificat sans clé privée ou hors validité.' }
$eku = @($cert.EnhancedKeyUsageList | Where-Object { $_.ObjectId -eq '1.3.6.1.5.5.7.3.3' })
if ($eku.Count -ne 1) { throw 'Le certificat ne permet pas la signature de code.' }
$chain = New-Object Security.Cryptography.X509Certificates.X509Chain
try {
    $chain.ChainPolicy.RevocationMode = [Security.Cryptography.X509Certificates.X509RevocationMode]::Online
    $chain.ChainPolicy.RevocationFlag = [Security.Cryptography.X509Certificates.X509RevocationFlag]::EntireChain
    $chain.ChainPolicy.VerificationFlags = [Security.Cryptography.X509Certificates.X509VerificationFlags]::NoFlag
    $chain.ChainPolicy.ApplicationPolicy.Add([Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.3')) | Out-Null
    if (-not $chain.Build($cert)) { throw 'Chaîne du certificat non approuvée ou révocation non vérifiable.' }
} finally { $chain.Dispose() }
foreach ($path in $ArtifactPath) {
    Assert-NoReparse $path
    $file = Get-Item -LiteralPath $path -ErrorAction Stop
    if ($file.PSIsContainer -or $file.Extension -notin @('.exe','.dll','.ps1')) { throw "Format non pris en charge : $path" }
    $args = @{ FilePath=$file.FullName; Certificate=$cert; HashAlgorithm='SHA256' }
    if ($TimestampServer) { $args.TimestampServer = $TimestampServer }
    $signature = Set-AuthenticodeSignature @args
    $verified = Get-AuthenticodeSignature -LiteralPath $file.FullName
    if ($signature.Status -ne 'Valid' -or $verified.Status -ne 'Valid' -or $verified.SignerCertificate.Thumbprint -ne $cert.Thumbprint) { throw "Signature non valide : $path" }
    [pscustomobject]@{ path=$file.FullName; signer=$cert.Thumbprint; status='Valid'; sha256=(Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash }
}
