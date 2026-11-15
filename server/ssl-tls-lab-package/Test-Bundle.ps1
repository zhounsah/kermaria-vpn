param([Parameter(Mandatory)][string]$ZipPath,[Parameter(Mandatory)][string]$ZipSha256,[Parameter(Mandatory)][string]$ManifestSha256,[Parameter(Mandatory)][string]$TestDirectory,[string]$ExpectedCommit='cd699bfa59e2f0bd6efbb055ab8fdc135a078bdd',[string]$ExpectedSchema='kermaria-server-lab-bundle-v1',[string]$ExpectedVersion='0.9.0')
$ErrorActionPreference='Stop'
if(Test-Path $TestDirectory){throw 'Fresh test directory required.'}
New-Item -ItemType Directory $TestDirectory | Out-Null
Add-Type -AssemblyName System.IO.Compression.FileSystem
$verify=Join-Path $PSScriptRoot 'Verify-Bundle.ps1'
function ReplaceEntry([string]$archive,[string]$name,[byte[]]$data){
 $z=[IO.Compression.ZipFile]::Open($archive,[IO.Compression.ZipArchiveMode]::Update)
 try {$z.GetEntry($name).Delete(); $e=$z.CreateEntry($name); $s=$e.Open(); try {$s.Write($data,0,$data.Length)} finally {$s.Dispose()}} finally {$z.Dispose()}
}
function AssertReject([string]$case,[string]$archive,[string]$archiveHash,[string]$manifestHash,[string]$message){
 try {& $verify -ZipPath $archive -ExpectedZipSha256 $archiveHash -ExpectedManifestSha256 $manifestHash -SignatureCheckDirectory (Join-Path $TestDirectory ("check-"+$case)) -ExpectedCommit $ExpectedCommit -ExpectedSchema $ExpectedSchema -ExpectedVersion $ExpectedVersion | Out-Null} catch {if($_.Exception.Message -notlike "*$message*"){throw}; return [ordered]@{test=$case;result='PASS';reason=$_.Exception.Message}}
 throw "Expected rejection: $case"
}
$results=@()
$a=Join-Path $TestDirectory 'tampered-file.zip'; Copy-Item $ZipPath $a
ReplaceEntry $a 'api/wwwroot/index.html' ([Text.Encoding]::UTF8.GetBytes('tampered'))
$results+=AssertReject 'archive-hash' $a $ZipSha256 $ManifestSha256 'Archive hash mismatch'
$results+=AssertReject 'content-hash' $a (Get-FileHash $a).Hash $ManifestSha256 'File hash mismatch'
$b=Join-Path $TestDirectory 'tampered-manifest.zip'; Copy-Item $ZipPath $b
$z=[IO.Compression.ZipFile]::OpenRead($b); try {$s=$z.GetEntry('manifest.json').Open(); $m=[IO.MemoryStream]::new(); try {$s.CopyTo($m); $raw=$m.ToArray()} finally {$s.Dispose();$m.Dispose()}} finally {$z.Dispose()}
$manifest=[Text.Encoding]::UTF8.GetString($raw).TrimStart([char]0xFEFF) | ConvertFrom-Json
$manifest.files[0].path='../escape.exe'
$bytes=[Text.UTF8Encoding]::new($false).GetBytes(($manifest | ConvertTo-Json -Depth 8))
ReplaceEntry $b 'manifest.json' $bytes
$bHash=(Get-FileHash $b).Hash
$results+=AssertReject 'manifest-hash' $b $bHash $ManifestSha256 'Manifest hash mismatch'
$sha=[Security.Cryptography.SHA256]::Create(); try {$changedManifestHash=([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-','')} finally {$sha.Dispose()}
$results+=AssertReject 'manifest-path' $b $bHash $changedManifestHash 'Invalid manifest path'
$c=Join-Path $TestDirectory 'unsafe-entry.zip'; Copy-Item $ZipPath $c
$z=[IO.Compression.ZipFile]::Open($c,[IO.Compression.ZipArchiveMode]::Update)
try { $entry=$z.CreateEntry('../escape.txt'); $stream=$entry.Open(); try {$stream.WriteByte(65)} finally {$stream.Dispose()} } finally {$z.Dispose()}
$results+=AssertReject 'archive-path' $c (Get-FileHash $c).Hash $ManifestSha256 'Unsafe or duplicate archive entry'
$results | ConvertTo-Json -Depth 4
