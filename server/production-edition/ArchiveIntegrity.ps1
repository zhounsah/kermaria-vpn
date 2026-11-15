function Assert-ManifestFiles($Index, $Files) {
 $names=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
 foreach($file in $Files){
  if(-not $names.Add([string]$file.path) -or $file.path -in @('manifest.json','manifest.p7s') -or -not $Index.ContainsKey([string]$file.path)){throw 'Manifest file list mismatch'}
  $entry=$Index[[string]$file.path]; if($entry.Length -ne $file.bytes){throw 'File length mismatch'}
  $stream=$entry.Open(); try { $hash=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($stream)) } finally {$stream.Dispose()}
  if($hash -ine $file.sha256){throw 'File hash mismatch'}
 }
 if($names.Count+2 -ne $Index.Count){throw 'Unlisted archive file'}
}
