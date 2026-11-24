function Get-KermariaCodeSigningCertificate {
    param(
        [Parameter(Mandatory)][string] $CertificatePath,
        [string[]] $ForbiddenReleaseMarker = @()
    )

    if ($CertificatePath -notmatch '^Cert:\\(CurrentUser|LocalMachine)\\My\\[A-Fa-f0-9]{40}$') {
        throw 'Indiquer un certificat explicite du magasin personnel Windows.'
    }
    $cert = Get-Item -LiteralPath $CertificatePath -ErrorAction Stop
    $now = Get-Date
    if (-not $cert.HasPrivateKey -or $cert.NotBefore -gt $now -or $cert.NotAfter -lt $now) {
        throw 'Certificat sans clé privée ou hors validité.'
    }
    $policy = '1.3.6.1.5.5.7.3.3'
    if (@($cert.EnhancedKeyUsageList | Where-Object { $_.ObjectId -eq $policy }).Count -ne 1) {
        throw 'Le certificat ne permet pas la signature de code.'
    }

    $chain = [Security.Cryptography.X509Certificates.X509Chain]::new()
    try {
        $chain.ChainPolicy.RevocationMode = [Security.Cryptography.X509Certificates.X509RevocationMode]::Online
        $chain.ChainPolicy.RevocationFlag = [Security.Cryptography.X509Certificates.X509RevocationFlag]::EntireChain
        $chain.ChainPolicy.VerificationFlags = [Security.Cryptography.X509Certificates.X509VerificationFlags]::NoFlag
        $chain.ChainPolicy.ApplicationPolicy.Add([Security.Cryptography.Oid]::new($policy)) | Out-Null
        if (-not $chain.Build($cert)) {
            throw 'Chaîne du certificat non approuvée ou révocation non vérifiable.'
        }
        if ($ForbiddenReleaseMarker.Count -ne 0) {
            foreach ($element in $chain.ChainElements) {
                $member = $element.Certificate
                $labels = @($member.Subject; $member.Issuer; $member.Extensions | ForEach-Object { $_.Format($false) })
                foreach ($marker in $ForbiddenReleaseMarker) {
                    if ($labels | Where-Object { $_ -and $_.IndexOf($marker, [StringComparison]::OrdinalIgnoreCase) -ge 0 }) {
                        throw 'La chaîne de distribution contient une référence à un environnement exclu.'
                    }
                }
            }
        }
        return $cert
    } finally { $chain.Dispose() }
}
