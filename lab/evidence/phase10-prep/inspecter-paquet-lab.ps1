# LAB_ONLY — inspecte exclusivement des fichiers explicitement fournis, sans installation ni génération.
[CmdletBinding()]
param([Parameter(Mandatory)][string[]]$Path)
$ErrorActionPreference = 'Stop'
foreach ($item in $Path) {
    $file = Get-Item -LiteralPath $item -Force
    if ($file.PSIsContainer -or $file.Extension -notin @('.inf', '.inx', '.sys', '.cat')) { throw "Fichier non pris en charge : $item" }
    $signature = Get-AuthenticodeSignature -LiteralPath $file.FullName
    $hash = Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256
    $acl = Get-Acl -LiteralPath $file.FullName
    [pscustomobject]@{ Path = $file.FullName; Length = $file.Length; SHA256 = $hash.Hash; SignatureStatus = $signature.Status; SignerSubject = $signature.SignerCertificate.Subject; Owner = $acl.Owner; Access = ($acl.AccessToString -join '; ') }
}
