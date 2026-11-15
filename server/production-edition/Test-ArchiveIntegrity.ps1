$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'ArchiveIntegrity.ps1')
Add-Type -AssemblyName System.IO.Compression
$memory=[IO.MemoryStream]::new()
try {
 $writer=[IO.Compression.ZipArchive]::new($memory,[IO.Compression.ZipArchiveMode]::Create,$true)
 try { foreach($name in @('payload','manifest.json','manifest.p7s')) { $entry=$writer.CreateEntry($name); $s=$entry.Open(); try { $data=[Text.Encoding]::UTF8.GetBytes('sample'); $s.Write($data,0,$data.Length) } finally {$s.Dispose()} } } finally {$writer.Dispose()}
 $memory.Position=0; $reader=[IO.Compression.ZipArchive]::new($memory,[IO.Compression.ZipArchiveMode]::Read,$true)
 try {
  $index=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::OrdinalIgnoreCase); foreach($entry in $reader.Entries){$index.Add($entry.FullName,$entry)}
  $digest=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes('sample')))
  $files=@([pscustomobject]@{path='payload';bytes=6;sha256=$digest})
  Assert-ManifestFiles $index $files
  $files[0].sha256='0'*64; $failed=$false
  try { Assert-ManifestFiles $index $files } catch { $failed=$true }; if(-not $failed){throw 'Tampered digest accepted'}
  $files[0].sha256=$digest; $files[0].bytes=7; $failed=$false
  try { Assert-ManifestFiles $index $files } catch { $failed=$true }; if(-not $failed){throw 'Tampered length accepted'}
  'PASS archive file integrity detects tampering; synthetic data only, no signing or GO fixture'
 } finally {$reader.Dispose()}
} finally {$memory.Dispose()}
