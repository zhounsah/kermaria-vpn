param(
    [Parameter(Mandatory)][string]$ArchivePath,
    [Parameter(Mandatory)][string]$Amd64DllPath,
    [Parameter(Mandatory)][string]$LicensePath
)
$ErrorActionPreference = 'Stop'
$expectedArchive = '07C256185D6EE3652E09FA55C0B673E2624B565E02C4B9091C79CA7D2F24EF51'
$expectedDll = 'E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE'
$expectedLicense = '183ADAC21E7D96C508C8FD34D394B7B6708BC81564AD1BAD61AB66143A008CD2'
$expectedSigner = 'DF98E075A012ED8C86FBCF14854B8F9555CB3D45'
function Assert-FileHash([string]$path, [string]$expected) {
    $item = Get-Item -LiteralPath $path -ErrorAction Stop
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw "Fichier Wintun invalide : $path" }
    $hash = (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash
    if ($hash -ne $expected) { throw "Empreinte Wintun incorrecte : $path" }
    return $hash
}
$archiveHash = Assert-FileHash $ArchivePath $expectedArchive
$dllHash = Assert-FileHash $Amd64DllPath $expectedDll
$licenseHash = Assert-FileHash $LicensePath $expectedLicense
if ([IO.Path]::GetFileName($Amd64DllPath) -ne 'wintun.dll' -or
    [IO.Path]::GetFileName($LicensePath) -ne 'LICENSE.txt') { throw 'Noms de fichiers Wintun inattendus.' }
$signature = Get-AuthenticodeSignature -LiteralPath $Amd64DllPath
if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Thumbprint -ne $expectedSigner) {
    throw 'Signature Authenticode officielle Wintun non valide.'
}
[pscustomobject]@{
    version = '0.14.1'
    source = 'https://www.wintun.net/builds/wintun-0.14.1.zip'
    archiveSha256 = $archiveHash
    amd64DllSha256 = $dllHash
    licenseSha256 = $licenseHash
    authenticode = $signature.Status.ToString()
    signerThumbprint = $signature.SignerCertificate.Thumbprint
}
