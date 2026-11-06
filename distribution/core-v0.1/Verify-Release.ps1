param([Parameter(Mandatory=$true)][string]$ReleaseDirectory)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = (Resolve-Path -LiteralPath $ReleaseDirectory).Path.TrimEnd('\','/')
$release = Get-Content -LiteralPath (Join-Path $root 'release-manifest.json') -Raw -Encoding UTF8 | ConvertFrom-Json
if ($release.schema -ne 1 -or $release.release -cne 'v0.1.0-rc.1' -or $release.scope -cne 'LAB_ONLY' -or
    $release.installable -ne $false -or $release.source_commit -cnotmatch '^[0-9a-f]{40}$') { throw 'Manifeste de livraison RC1 invalide.' }
foreach ($item in @(@('Kermaria-Core-Server-v0.1.0-rc.1','server_manifest_sha256'),
                    @('Kermaria-Core-Client-Windows-v0.1.0-rc.1','client_manifest_sha256'))) {
    $directory = Join-Path $root $item[0]
    $expected = [string]$release.($item[1])
    if ($expected -cnotmatch '^[0-9a-f]{64}$' -or
        (Get-FileHash -LiteralPath (Join-Path $directory 'manifest.json') -Algorithm SHA256).Hash.ToLowerInvariant() -cne $expected) {
        throw "Empreinte de paquet RC1 incohérente : $($item[0])"
    }
    & (Join-Path $PSScriptRoot 'Verify-Package.ps1') -PackageDirectory $directory
    $manifest = Get-Content -LiteralPath (Join-Path $directory 'manifest.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($manifest.source_commit -cne $release.source_commit -or $manifest.version -cne $release.release) {
        throw "Source de paquet RC1 incohérente : $($item[0])"
    }
}
Write-Host "Livraison RC1 cohérente, source $($release.source_commit). Qualification native non vérifiée."
