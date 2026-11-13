param([Parameter(Mandatory=$true)][string]$PublishDirectory)
$ErrorActionPreference = 'Stop'
$directory = (Get-Item -LiteralPath $PublishDirectory).FullName
if ((Get-Item -LiteralPath $directory).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Répertoire redirigé interdit.' }
if (@(Get-ChildItem -LiteralPath $directory -Directory -Force).Count -ne 0) { throw 'Sous-répertoires non pris en charge.' }
$destination = Join-Path $directory 'helper-manifest.json'
if (Test-Path -LiteralPath $destination) { throw 'Manifeste existant : utiliser une nouvelle publication.' }
$files = @(Get-ChildItem -LiteralPath $directory -File -Force | Sort-Object Name | ForEach-Object {
    if (($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $_.Name -notmatch '^[A-Za-z0-9._-]{1,128}$') { throw "Fichier invalide : $($_.Name)" }
    [ordered]@{ name=$_.Name; size=$_.Length; sha256=(Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant() }
})
foreach ($required in @('Kermaria.Update.ApplyLab.exe','Kermaria.Update.ApplyLab.dll','Kermaria.Update.dll')) {
    if (-not ($files.name -ccontains $required)) { throw "Fichier requis absent : $required" }
}
$json = [ordered]@{ schema='kermaria-helper-snapshot-v1'; protocol='kermaria-update-helper-auto-v2'; files=$files } | ConvertTo-Json -Depth 5 -Compress
$stream = [IO.FileStream]::new($destination,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
try {
    $bytes = [Text.UTF8Encoding]::new($false).GetBytes($json)
    $stream.Write($bytes,0,$bytes.Length)
    $stream.Flush($true)
} finally { $stream.Dispose() }
Get-FileHash -LiteralPath $destination -Algorithm SHA256 | Select-Object Algorithm,Hash
