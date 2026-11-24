param(
    [Parameter(Mandatory=$true)][string] $CertificatePath,
    [Parameter(Mandatory=$true)][string[]] $ArtifactPath,
    [string] $TimestampServer
)
. (Join-Path $PSScriptRoot 'Common.ps1')
. (Join-Path $PSScriptRoot 'CodeSigningCertificate.ps1')
$cert = Get-KermariaCodeSigningCertificate -CertificatePath $CertificatePath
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
