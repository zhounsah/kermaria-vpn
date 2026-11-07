[CmdletBinding()]
param([Parameter(Mandatory)][string]$MsiPath)

$ErrorActionPreference = 'Stop'
$expectedHash = 'EED33C02339D84972D11C90DFD67B3DADC46A775F6C9BBAC91A4AE2525EE6DBD'
$expectedSize = 182312960
$expectedCertificate = 'A3F564AC1DF733C5E34028893C20A2E70BB252535EE9D94E64573AD9606219A6'

if ($MsiPath -cnotmatch '^[A-Za-z]:\\' -or -not [IO.Path]::IsPathRooted($MsiPath)) {
    throw 'Chemin MSI local absolu requis.'
}
$file = Get-Item -LiteralPath $MsiPath -ErrorAction Stop
if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or
    $file.Length -ne $expectedSize -or
    (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash -ne $expectedHash) {
    throw 'RC2_MSI_018_HASH_OR_LENGTH_MISMATCH'
}

$authenticode = Get-AuthenticodeSignature -LiteralPath $file.FullName
if ($authenticode.Status -ne 'Valid' -or $null -eq $authenticode.SignerCertificate) {
    throw 'Signature Authenticode invalide.'
}
$digest = [Security.Cryptography.SHA256]::Create()
try { $certificateHash = ([BitConverter]::ToString($digest.ComputeHash($authenticode.SignerCertificate.RawData))).Replace('-', '') }
finally { $digest.Dispose() }
if ($certificateHash -ne $expectedCertificate) { throw 'Signataire LAB_ONLY inattendu.' }

$chain = [Security.Cryptography.X509Certificates.X509Chain]::new()
try {
    $chain.ChainPolicy.RevocationMode = 'Online'
    $chain.ChainPolicy.RevocationFlag = 'ExcludeRoot'
    $chain.ChainPolicy.VerificationFlags = 'NoFlag'
    $chain.ChainPolicy.ApplicationPolicy.Add([Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.3')) | Out-Null
    if (-not $chain.Build($authenticode.SignerCertificate) -or $chain.ChainStatus.Count -ne 0) {
        throw 'Chaîne de signature de code invalide ou révocation indisponible.'
    }
}
finally { $chain.Dispose() }

$installer = New-Object -ComObject WindowsInstaller.Installer
$database = $installer.OpenDatabase($file.FullName, 0)
$view = $database.OpenView("SELECT ``Value`` FROM ``Property`` WHERE ``Property`` = 'ProductVersion'")
try {
    $view.Execute()
    $row = $view.Fetch()
    if ($null -eq $row -or $row.StringData(1) -ne '0.1.8') { throw 'ProductVersion MSI inattendue.' }
}
finally { $view.Close() }

[pscustomobject]@{Scope='LAB_ONLY';Version='0.1.8';Sha256=$expectedHash;Length=$expectedSize;Authenticode='Valid';Chain='Valid';Status='PREPARED_ONLY'}
