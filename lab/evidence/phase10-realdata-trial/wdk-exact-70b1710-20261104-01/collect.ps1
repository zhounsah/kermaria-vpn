# Collecte après interruption du collecteur : lecture seule dans l'invité.
$ErrorActionPreference='Stop'
$root='C:\LAB_ONLY\wdk-exact-70b1710-20261104-01'
$cred=Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPBuild.cred.xml')
$hostSession=New-PSSession -ComputerName 'KERMARIA-SRV-01' -ErrorAction Stop
try {
 $result=Invoke-Command -Session $hostSession -ArgumentList $cred,$root -ScriptBlock {
  param($cred,$root)
  $g=New-PSSession -VMId ([guid]'e44d8b9f-0649-47e4-be63-065f9a761631') -Credential $cred -ErrorAction Stop
  try { Invoke-Command -Session $g -ArgumentList $root -ScriptBlock {
   param($root)
   $ErrorActionPreference='Stop'
   $archive=Join-Path $root 'source.zip'
   Add-Type -AssemblyName System.IO.Compression.FileSystem
   $zip=[IO.Compression.ZipFile]::OpenRead($archive); $count=0
   try { foreach($entry in $zip.Entries) {
    if($entry.FullName.EndsWith('/')) { continue }
    $stream=$entry.Open(); $h=[Security.Cryptography.SHA256]::Create()
    try { $expected=([BitConverter]::ToString($h.ComputeHash($stream))).Replace('-','') } finally { $stream.Dispose(); $h.Dispose() }
    if ((Get-FileHash -LiteralPath (Join-Path "$root\source" $entry.FullName) -Algorithm SHA256).Hash -ne $expected) { throw "Source différente: $($entry.FullName)" }
    $count++
   } } finally { $zip.Dispose() }
   $files=@(Get-ChildItem $root -File | Where-Object { $_.Name -ne 'source.zip' } | ForEach-Object { [pscustomobject]@{Name=$_.Name;Length=$_.Length;SHA256=(Get-FileHash $_.FullName -Algorithm SHA256).Hash;Data=[Convert]::ToBase64String([IO.File]::ReadAllBytes($_.FullName))} })
   $artifacts=@(Get-ChildItem "$root\source\windows\driver" -Recurse -File | Where-Object {$_.Extension -in '.sys','.cat','.inf'} | ForEach-Object { [pscustomobject]@{Path=$_.FullName;Name=$_.Name;Length=$_.Length;SHA256=(Get-FileHash $_.FullName -Algorithm SHA256).Hash;Signature=if($_.Extension -eq '.sys'){(Get-AuthenticodeSignature $_.FullName).Status.ToString()}else{$null}} })
   [pscustomobject]@{ArchiveSHA256=(Get-FileHash $archive -Algorithm SHA256).Hash;VerifiedSourceFiles=$count;CollectedAt=(Get-Date).ToString('o');BatchExitCode=$null;Artifacts=$artifacts;Files=$files}
  } -ErrorAction Stop } finally {Remove-PSSession $g}
 } -ErrorAction Stop
 foreach($file in $result.Files) {
  if($file.Name -notmatch '^[A-Za-z0-9._-]+$') {throw 'Nom invalide.'}
  $path=Join-Path $PSScriptRoot $file.Name
  [IO.File]::WriteAllBytes($path,[Convert]::FromBase64String($file.Data))
  if((Get-Item $path).Length -ne $file.Length -or (Get-FileHash $path -Algorithm SHA256).Hash -ne $file.SHA256){throw 'Transfert altéré.'}
 }
 $result | Select-Object ArchiveSHA256,VerifiedSourceFiles,CollectedAt,BatchExitCode,Artifacts,@{Name='Files';Expression={@($_.Files | Select-Object Name,Length,SHA256)}} | ConvertTo-Json -Depth 10 | Set-Content -Encoding UTF8 (Join-Path $PSScriptRoot 'collection.json')
} finally {Remove-PSSession $hostSession}
