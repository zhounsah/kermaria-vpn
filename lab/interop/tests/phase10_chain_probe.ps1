param([Parameter(Mandatory)][string]$RootPath, [Parameter(Mandatory)][string]$LeafPath)
$ErrorActionPreference = 'Stop'
$root = [System.Security.Cryptography.X509Certificates.X509CertificateLoader]::LoadCertificateFromFile($RootPath)
$leaf = [System.Security.Cryptography.X509Certificates.X509CertificateLoader]::LoadCertificateFromFile($LeafPath)
$chain = [System.Security.Cryptography.X509Certificates.X509Chain]::new()
try {
    $policy = $chain.ChainPolicy
    $policy.TrustMode = [System.Security.Cryptography.X509Certificates.X509ChainTrustMode]::CustomRootTrust
    $policy.CustomTrustStore.Add($root) | Out-Null
    $policy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::Online
    $policy.RevocationFlag = [System.Security.Cryptography.X509Certificates.X509RevocationFlag]::ExcludeRoot
    $policy.VerificationFlags = [System.Security.Cryptography.X509Certificates.X509VerificationFlags]::NoFlag
    $policy.DisableCertificateDownloads = $true
    $policy.UrlRetrievalTimeout = [TimeSpan]::FromSeconds(3)
    $policy.ApplicationPolicy.Add([System.Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.1')) | Out-Null
    $valid = $chain.Build($leaf)
    [pscustomobject]@{ Valid = $valid; Status = @($chain.ChainStatus | ForEach-Object { $_.Status.ToString() }) } | ConvertTo-Json -Compress
} finally { $chain.Dispose(); $leaf.Dispose(); $root.Dispose() }
