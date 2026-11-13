# LAB_ONLY: run inside KVP-WDK-BUILD-LAB after authorization; no build, signing or installation.
[CmdletBinding()]
param(
    [ValidatePattern('^p10-datatrial-24a9b7e-[0-9]{2}$')]
    [string]$RunId = 'p10-datatrial-24a9b7e-02'
)
$ErrorActionPreference = 'Stop'
$archive = 'C:\LAB_ONLY\LAB_ONLY-source-p10-linkwired-24a9b7e-01.zip'
$expectedHash = '3CB10966358841865A96074CD99404203D0019311C1E3D84A40DAC4492DBB76B'
$base = 'C:\LAB_ONLY'
$run = Join-Path $base ('wdk-' + $RunId)
$src = Join-Path $run 'source'
if (Test-Path -LiteralPath $run) { throw 'Run folder already exists: do not overwrite or reuse' }
if (-not (Test-Path -LiteralPath $archive -PathType Leaf)) { throw 'Pinned source ZIP missing' }
if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ine $expectedHash) { throw 'Archive SHA256 mismatch' }
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip = [IO.Compression.ZipFile]::OpenRead($archive)
try {
    $files = @($zip.Entries | Where-Object { -not [string]::IsNullOrEmpty($_.Name) })
    if ($files.Count -ne 297) { throw "Expected 297 source files; found $($files.Count)" }
    $prefix = [IO.Path]::GetFullPath($src + [IO.Path]::DirectorySeparatorChar)
    foreach ($item in $files) {
        $target = [IO.Path]::GetFullPath((Join-Path $src $item.FullName.Replace('/','\')))
        if (-not $target.StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase)) {
            throw ('Unsafe ZIP entry: ' + $item.FullName)
        }
    }
    [IO.Directory]::CreateDirectory($src) | Out-Null
    [IO.Compression.ZipFile]::ExtractToDirectory($archive, $src)
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        foreach ($item in $files) {
            $target = [IO.Path]::GetFullPath((Join-Path $src $item.FullName.Replace('/','\')))
            if (-not (Test-Path -LiteralPath $target -PathType Leaf)) { throw ('Missing extracted file: ' + $item.FullName) }
            $stream = $item.Open()
            try {
                $expected = [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-','')
            } finally { $stream.Dispose() }
            $actual = (Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash
            if ($expected -ine $actual) { throw ('Extracted file hash mismatch: ' + $item.FullName) }
        }
    } finally { $sha.Dispose() }
    $project = Join-Path $src 'windows\driver\KermariaVpnLab.vcxproj'
    if (-not (Test-Path -LiteralPath $project -PathType Leaf)) { throw 'WDK project absent from verified extraction' }
    Write-Output ('READY LAB_ONLY NEW RUN: ' + $run)
    Write-Output ('PINNED_ARCHIVE_SHA256=' + $expectedHash)
    Write-Output ('EXTRACTED_FILES_VERIFIED=' + $files.Count)
} finally { $zip.Dispose() }
