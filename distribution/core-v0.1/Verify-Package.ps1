param([Parameter(Mandatory=$true)][string]$PackageDirectory)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = (Resolve-Path -LiteralPath $PackageDirectory).Path.TrimEnd('\','/')
$manifestPath = Join-Path $root 'manifest.json'
if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) { throw 'Manifeste absent.' }
$manifest = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
if ($manifest.schema -ne 1 -or $manifest.scope -ne 'LAB_ONLY' -or $manifest.installable -ne $false -or $manifest.driver_included -ne $false -or $manifest.source_commit -notmatch '^[0-9a-f]{40}$' -or $manifest.package -notin @('serveur','client') -or
    ($null -ne $manifest.PSObject.Properties['version'] -and $manifest.version -cne 'v0.1.0-rc.1')) { throw 'Métadonnées invalides.' }
if ($null -ne $manifest.PSObject.Properties['version']) {
    $expectedName = if ($manifest.package -eq 'serveur') { 'Kermaria-Core-Server-v0.1.0-rc.1' } else { 'Kermaria-Core-Client-Windows-v0.1.0-rc.1' }
    if ($manifest.artifact_name -cne $expectedName -or (Split-Path -Leaf $root) -cne $expectedName) { throw 'Nom de paquet RC1 incohérent.' }
}
foreach ($item in Get-ChildItem -LiteralPath $root -Force -Recurse) {
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Lien interdit dans le paquet.' }
}
$seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($entry in $manifest.files) {
    $relative = [string]$entry.path
    if ($relative -notmatch '^[A-Za-z0-9_./-]+$' -or $relative -match '(^|/)\.\.?(/|$)' -or $relative.StartsWith('/') -or $relative -eq 'manifest.json' -or -not $seen.Add($relative)) { throw 'Chemin de manifeste invalide ou dupliqué.' }
    if ($entry.sha256 -cnotmatch '^[0-9a-f]{64}$' -or $entry.bytes -lt 0) { throw 'Empreinte ou taille invalide.' }
    $file = Join-Path $root $relative.Replace('/','\')
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw "Fichier manquant : $relative" }
    $actual = Get-Item -LiteralPath $file
    if ($actual.Length -ne $entry.bytes -or (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant() -cne $entry.sha256) { throw "Fichier modifié : $relative" }
}
foreach ($item in Get-ChildItem -LiteralPath $root -Force -Recurse) {
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Lien interdit dans le paquet.' }
    if (-not $item.PSIsContainer) {
        $relative = $item.FullName.Substring($root.Length).TrimStart('\','/').Replace('\','/')
        if ($relative -ne 'manifest.json' -and -not $seen.Contains($relative)) { throw "Fichier non déclaré : $relative" }
    }
}
$required = if ($manifest.package -eq 'serveur') { @('moteur/kvp-server-lab.exe','moteur/kvp-crl-host-lab.exe','tools/run_encrypted_server.py','tools/prepare_server_csr.py','api/Kermaria.ControlApi.exe','web/index.html') } else { @('agent/Kermaria.Agent.exe','wpf/Kermaria.Client.exe','cli/Kermaria.PilotCli.Lab.exe') }
if ($null -ne $manifest.PSObject.Properties['version']) { $required += @('README.md','install/Install-Components.ps1','install/Uninstall-Components.ps1','install/Install-Common.ps1','install/Verify-Package.ps1') }
foreach ($path in $required) { if (-not $seen.Contains($path)) { throw "Composant obligatoire absent : $path" } }
Write-Host "Intégrité vérifiée : $($manifest.package) ($($seen.Count) fichiers), source $($manifest.source_commit). Signature et fonctionnement non vérifiés."
