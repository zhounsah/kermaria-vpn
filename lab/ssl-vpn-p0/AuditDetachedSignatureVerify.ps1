$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.Security.Cryptography.Pkcs
$request=[Console]::In.ReadToEnd() | ConvertFrom-Json
$manifest=[Convert]::FromBase64String($request.manifest)
$signature=[Convert]::FromBase64String($request.signature)
if($manifest.Length -lt 1 -or $manifest.Length -gt 67108864 -or $signature.Length -lt 1 -or $signature.Length -gt 1048576){throw 'Input length invalid'}
$cms=[Security.Cryptography.Pkcs.SignedCms]::new([Security.Cryptography.Pkcs.ContentInfo]::new($manifest),$true)
$cms.Decode($signature)
if($cms.SignerInfos.Count -ne 1 -or $null -eq $cms.SignerInfos[0].Certificate){throw 'Signer count invalid'}
$signer=$cms.SignerInfos[0]
if($signer.CounterSignerInfos.Count -ne 0 -or $signer.UnsignedAttributes.Count -ne 0){throw 'Unsigned attributes refused'}
if($signer.DigestAlgorithm.Value -cne '2.16.840.1.101.3.4.2.1' -or
    $signer.SignatureAlgorithm.Value -cnotin @('1.2.840.113549.1.1.1','1.2.840.113549.1.1.11')){throw 'Algorithm refused'}
$cert=$signer.Certificate
if($cert.Thumbprint -cne '77931DA59EA5084AA8538C084B816C2CBFEEA034' -or
    $cert.GetCertHashString([Security.Cryptography.HashAlgorithmName]::SHA256) -cne 'C1F8B690188BE9E0AE5583E7168B4A30BA73CE5AB4873A2E754DEA60FF992CD4'){throw 'Signer pin refused'}
$cms.CheckSignature($true)
$chain=[Security.Cryptography.X509Certificates.X509Chain]::new()
try {
 $chain.ChainPolicy.RevocationMode=[Security.Cryptography.X509Certificates.X509RevocationMode]::Online
 $chain.ChainPolicy.RevocationFlag=[Security.Cryptography.X509Certificates.X509RevocationFlag]::ExcludeRoot
 $chain.ChainPolicy.VerificationFlags=[Security.Cryptography.X509Certificates.X509VerificationFlags]::NoFlag
 $chain.ChainPolicy.UrlRetrievalTimeout=[TimeSpan]::FromSeconds(10)
 [void]$chain.ChainPolicy.ApplicationPolicy.Add([Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.3'))
 foreach($extra in $cms.Certificates){[void]$chain.ChainPolicy.ExtraStore.Add($extra)}
 if(-not $chain.Build($cert) -or $chain.ChainStatus.Count -ne 0){throw 'Online chain refused'}
 [ordered]@{manifestSha256=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($manifest)).ToLowerInvariant();
  signatureSha256=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($signature)).ToLowerInvariant();
  signer=[Convert]::ToBase64String($cert.RawData);certificates=@($chain.ChainElements|ForEach-Object {[Convert]::ToBase64String($_.Certificate.RawData)})} | ConvertTo-Json -Compress -Depth 5
}finally{$chain.Dispose()}
