param([Parameter(Mandatory)][string]$Bundle,[Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{40}$')][string]$ExpectedCommit,
 [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$ExpectedSignerCertificateSha256)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'ArchiveIntegrity.ps1')
Add-Type -AssemblyName System.Security.Cryptography.Pkcs
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip=[IO.Compression.ZipFile]::OpenRead([IO.Path]::GetFullPath($Bundle))
try {
 $index=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::OrdinalIgnoreCase)
 foreach($entry in $zip.Entries){
  $name=$entry.FullName
  if($name.EndsWith('/')){continue}
  if($name.StartsWith('/') -or $name.Contains('\') -or $name.Contains(':') -or @($name.Split('/') | Where-Object { $_ -in @('', '.', '..') }).Count -ne 0 -or -not $index.TryAdd($name,$entry)){throw 'Unsafe or duplicate archive path'}
 }
 function Bytes($name,[long]$limit) {
  if(-not $index.ContainsKey($name)){throw "Archive entry missing: $name"}; $entry=$index[$name]
  if($entry.Length -lt 1 -or $entry.Length -gt $limit){throw "Archive entry size invalid: $name"}
  $stream=$entry.Open(); try { $memory=[IO.MemoryStream]::new(); try { $stream.CopyTo($memory); return ,$memory.ToArray() } finally {$memory.Dispose()} } finally {$stream.Dispose()}
 }
 $manifestBytes=Bytes 'manifest.json' 67108864; $signature=Bytes 'manifest.p7s' 1048576
 $content=[Security.Cryptography.Pkcs.ContentInfo]::new($manifestBytes); $cms=[Security.Cryptography.Pkcs.SignedCms]::new($content,$true); $cms.Decode($signature); $cms.CheckSignature($false)
 if($cms.SignerInfos.Count -ne 1 -or -not [string]::Equals($cms.SignerInfos[0].Certificate.GetCertHashString([Security.Cryptography.HashAlgorithmName]::SHA256),$ExpectedSignerCertificateSha256,[StringComparison]::OrdinalIgnoreCase)){throw 'Manifest signer mismatch'}
 $chain=[Security.Cryptography.X509Certificates.X509Chain]::new()
 try { $chain.ChainPolicy.RevocationMode=[Security.Cryptography.X509Certificates.X509RevocationMode]::Online; $chain.ChainPolicy.RevocationFlag=[Security.Cryptography.X509Certificates.X509RevocationFlag]::EntireChain; $chain.ChainPolicy.VerificationFlags=[Security.Cryptography.X509Certificates.X509VerificationFlags]::NoFlag; $chain.ChainPolicy.ApplicationPolicy.Add([Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.3')) | Out-Null; if(-not $chain.Build($cms.SignerInfos[0].Certificate)){throw 'Signer trust or online revocation failed'} } finally {$chain.Dispose()}
 $manifest=[Text.Encoding]::UTF8.GetString($manifestBytes) | ConvertFrom-Json
 if($manifest.schema -cne 'kermaria-server-production-candidate-v1' -or $manifest.scope -cne 'PRODUCTION_TARGET_CANDIDATE' -or $manifest.version -cne '1.0.0' -or $manifest.sourceCommit -cne $ExpectedCommit -or $manifest.nativeRuntimeReady -ne $false -or $manifest.deployment -cne 'NO_GO'){throw 'Manifest contract mismatch'}
 Assert-ManifestFiles $index $manifest.files
 'PASS signed manifest and archive file digests; native runtime remains NO_GO'
} finally {$zip.Dispose()}
