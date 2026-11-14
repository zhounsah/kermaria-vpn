param(
 [Parameter(Mandatory)][string]$Directory,
 [Parameter(Mandatory)][ValidateSet('client','server')][string]$ExpectedEdition,
 [Parameter(Mandatory)][string]$ExpectedVersion,
 [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{40}$')][string]$ExpectedCommit
)
$ErrorActionPreference='Stop'
$root=(Resolve-Path -LiteralPath $Directory).Path
$manifestFile=Get-Item -LiteralPath (Join-Path $root 'edition-manifest.json')
if($manifestFile.Length -gt 1048576 -or ($manifestFile.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Edition manifest invalid.'}
$m=Get-Content -LiteralPath $manifestFile.FullName -Raw|ConvertFrom-Json
if($m.schema -cne 'kermaria-lab-edition-v1' -or $m.scope -cne 'LAB_ONLY_NOT_PUBLISHED' -or
 $m.edition -cne $ExpectedEdition -or $m.version -cne $ExpectedVersion -or $m.sourceCommit -cne $ExpectedCommit -or
 $m.transportPrimary -cne 'tls_tcp' -or $m.tlsMinimum -cne '1.3' -or $m.protocolAdmission -cne 'KVP3' -or
 $m.sourceDirty -isnot [bool] -or $m.nativeVpnQualified -ne $false){throw 'Edition contract mismatch.'}
$expectedOs=if($ExpectedEdition -eq 'client'){'windows-11-x64'}else{'windows-server-2025-x64'}
if($m.targetOS -cne $expectedOs){throw 'Unexpected target OS.'}
foreach($field in @(@('package',$m.packageSha256),@('buildManifest',$m.buildManifestSha256))){
 $relative=$m.($field[0])
 if($relative -notmatch '^[A-Za-z0-9._-]+$' -or $relative -in @('.','..')){throw 'Unsafe artifact name.'}
 $file=Get-Item -LiteralPath (Join-Path $root $relative)
 if($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
  $field[1] -notmatch '^[A-Fa-f0-9]{64}$' -or (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash -ine $field[1]){throw 'Artifact hash mismatch.'}
}
$signature=if($ExpectedEdition -eq 'client'){
 $sig=Get-AuthenticodeSignature -LiteralPath (Join-Path $root $m.package)
 if($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Thumbprint -cne $m.signerThumbprint){throw 'Client MSI signature invalid.'}
 'Valid'
}else{
 if([IO.Path]::GetExtension($m.package) -cne '.zip'){throw 'Server bundle format invalid.'}
 # Authenticode does not sign ZIP containers. The server's build verifier must
 # validate the signed contained binaries; this layer binds the ZIP and manifest.
 'NotApplicableToZip'
}
[ordered]@{edition=$ExpectedEdition;version=$ExpectedVersion;packageSha256=$m.packageSha256;signature=$signature;sourceCommit=$ExpectedCommit;sourceDirty=$m.sourceDirty;nativeVpnQualified=$false}|ConvertTo-Json
