param(
    [Parameter(Mandatory=$true)][string] $PublishDirectory,
    [Parameter(Mandatory=$true)][string] $OutputDirectory,
    [Parameter(Mandatory=$true)][string] $Version,
    [Parameter(Mandatory=$true)][string] $Revision
)
. (Join-Path $PSScriptRoot 'Common.ps1')
if ($Version -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$' -or $Revision -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$') { throw 'Version ou révision invalide.' }
$source = (Resolve-Path -LiteralPath $PublishDirectory).Path.TrimEnd('\')
Assert-NoChildrenReparse $source
$out = [IO.Path]::GetFullPath($OutputDirectory).TrimEnd('\')
if ($out -eq $source -or $out.StartsWith($source + '\', [StringComparison]::OrdinalIgnoreCase)) { throw 'La sortie doit être hors du dossier publié.' }
Assert-NoReparse $out
foreach ($required in @('Kermaria.ControlApi.exe','wwwroot-prod-standby\index.html','wwwroot-prod-standby\standby.js','wwwroot-prod-standby\standby.css')) {
    if (-not (Test-Path -LiteralPath (Join-Path $source $required) -PathType Leaf)) { throw "Composant requis absent : $required" }
}
$items = @(Get-ChildItem -LiteralPath $source -Recurse -Force -File | Sort-Object FullName)
$files = @()
foreach ($item in $items) {
    $relative = $item.FullName.Substring($source.Length + 1).Replace('\','/')
    Assert-SafeRelativePath $relative
    $files += [ordered]@{ path = $relative; length = $item.Length; sha256 = (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash }
}
if (-not (Test-Path -LiteralPath $out)) { New-Item -ItemType Directory -Path $out | Out-Null }
$zipPath = Join-Path $out "KermariaVPN-ProdStandby-$Version-$Revision.zip"
$manifestPath = Join-Path $out "KermariaVPN-ProdStandby-$Version-$Revision.manifest.json"
if ((Test-Path -LiteralPath $zipPath) -or (Test-Path -LiteralPath $manifestPath)) { throw 'La sortie existe déjà.' }
try {
    $zip = [IO.Compression.ZipFile]::Open($zipPath, [IO.Compression.ZipArchiveMode]::Create)
    try {
        foreach ($item in $items) {
            $relative = $item.FullName.Substring($source.Length + 1).Replace('\','/')
            [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $item.FullName, $relative, [IO.Compression.CompressionLevel]::Optimal) | Out-Null
        }
    } finally { $zip.Dispose() }
    $hash = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash
    $manifest = [ordered]@{ schema = 'kermaria-prod-standby-package-v1'; mode = 'PROD_STANDBY'; version = $Version; revision = $Revision; packageSha256 = $hash; files = $files }
    [IO.File]::WriteAllText($manifestPath, ($manifest | ConvertTo-Json -Depth 6), (New-Object Text.UTF8Encoding($false)))
    $null = Assert-Package $zipPath $manifestPath $hash
    [pscustomobject]@{ package = $zipPath; manifest = $manifestPath; sha256 = $hash; files = $files.Count }
} catch {
    Remove-Item -LiteralPath $zipPath, $manifestPath -Force -ErrorAction SilentlyContinue
    throw
}
