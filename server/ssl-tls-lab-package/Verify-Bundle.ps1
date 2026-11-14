param([Parameter(Mandatory)][string]$ZipPath,[Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$ExpectedZipSha256,[Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$ExpectedManifestSha256,[Parameter(Mandatory)][string]$SignatureCheckDirectory,[string]$ExpectedCommit='cd699bfa59e2f0bd6efbb055ab8fdc135a078bdd',[string]$ExpectedSchema='kermaria-server-lab-bundle-v1',[string]$ExpectedVersion='0.9.0')
$ErrorActionPreference='Stop'
if((Get-FileHash -LiteralPath $ZipPath -Algorithm SHA256).Hash -ine $ExpectedZipSha256){throw 'Archive hash mismatch.'}
if(Test-Path -LiteralPath $SignatureCheckDirectory){throw 'Fresh signature check directory required.'}
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip=[IO.Compression.ZipFile]::OpenRead([IO.Path]::GetFullPath($ZipPath))
try {
 $map=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::OrdinalIgnoreCase)
 foreach($entry in $zip.Entries){
  $name=$entry.FullName
  if($name -notmatch '^[A-Za-z0-9._/-]+$' -or $name.StartsWith('/') -or $name -match '(^|/)\.\.?(/|$)' -or $name.EndsWith('/') -or $map.ContainsKey($name)){throw 'Unsafe or duplicate archive entry.'}
  $map.Add($name,$entry)
 }
 if(!$map.ContainsKey('manifest.json')){throw 'Manifest missing.'}
 function ReadBytes($entry){$stream=$entry.Open(); try {$memory=[IO.MemoryStream]::new(); try {$stream.CopyTo($memory); return ,$memory.ToArray()} finally {$memory.Dispose()}} finally {$stream.Dispose()}}
 function HashBytes([byte[]]$bytes){$h=[Security.Cryptography.SHA256]::Create(); try {return ([BitConverter]::ToString($h.ComputeHash($bytes))).Replace('-','')} finally {$h.Dispose()}}
 $manifestBytes=ReadBytes $map['manifest.json']
 if((HashBytes $manifestBytes) -ine $ExpectedManifestSha256){throw 'Manifest hash mismatch.'}
 $manifest=([Text.Encoding]::UTF8.GetString($manifestBytes).TrimStart([char]0xFEFF) | ConvertFrom-Json)
 if($manifest.schema -cne $ExpectedSchema -or $manifest.scope -cne 'LAB_ONLY' -or $manifest.version -cne $ExpectedVersion -or $manifest.sourceCommit -cne $ExpectedCommit){throw 'Manifest contract mismatch.'}
 $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
 New-Item -ItemType Directory -Path $SignatureCheckDirectory | Out-Null
 $signed=0
 foreach($file in $manifest.files){
  $name=[string]$file.path
  if($name -notmatch '^[A-Za-z0-9._/-]+$' -or $name -match '(^|/)\.\.?(/|$)' -or $name.StartsWith('/') -or $name -ieq 'manifest.json' -or !$seen.Add($name) -or !$map.ContainsKey($name)){throw 'Invalid manifest path.'}
  $bytes=ReadBytes $map[$name]
  if($bytes.Length -ne $file.bytes -or (HashBytes $bytes) -ine $file.sha256){throw "File hash mismatch: $name"}
  if($file.codeSigned){
   $temp=Join-Path $SignatureCheckDirectory (('{0:D4}' -f $signed)+[IO.Path]::GetExtension($name))
   [IO.File]::WriteAllBytes($temp,$bytes)
   $signature=Get-AuthenticodeSignature -LiteralPath $temp
   if($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Thumbprint -ne $manifest.signerThumbprint){throw "Signature invalid: $name"}
   $signed++
  }
 }
 if($map.Count -ne ($seen.Count+1)){throw 'Unlisted archive entries.'}
 if($signed -lt 1){throw 'No signed binaries.'}
 [pscustomobject]@{status='PASS';files=$seen.Count;signed=$signed;archiveSha256=$ExpectedZipSha256;manifestSha256=$ExpectedManifestSha256}
} finally {$zip.Dispose()}
