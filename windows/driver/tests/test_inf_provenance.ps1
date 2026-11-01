# LAB_ONLY : exécute localement le garde INF du script de packaging, sans VM.
$ErrorActionPreference = 'Stop'
$packager = Join-Path $PSScriptRoot '..\package\invoke-inf2cat-memory-lab.ps1'
$text = Get-Content -LiteralPath $packager -Raw -Encoding UTF8
$match = [regex]::Match($text, '(?s)(\$infSource = Join-Path \$build ''KermariaVpnLab-candidate\.inf''.*?\r?\n\s*\})\s*\$sys =')
if (-not $match.Success) { throw 'Garde de provenance INF introuvable.' }
$guard = [scriptblock]::Create($match.Groups[1].Value)
$build = Join-Path ([IO.Path]::GetTempPath()) ('kvp-inf-proof-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $build | Out-Null
$path = Join-Path $build 'KermariaVpnLab-candidate.inf'
try {
    [IO.File]::WriteAllText($path, 'LAB_ONLY INF')
    $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
    $source = [pscustomobject]@{ InfUnchanged=$true; InfSHA256Before=$hash; InfSHA256After=$hash }
    & $guard
    $source = [pscustomobject]@{ InfUnchanged=$true; InfSHA256Before=$hash; InfSHA256After=('0' * 64) }
    $rejected = $false
    try { & $guard } catch { $rejected = $_.Exception.Message -match 'INF non attribuable' }
    if (-not $rejected) { throw 'Deux empreintes INF différentes ont été acceptées.' }
    $source = [pscustomobject]@{ InfUnchanged=$true; InfSHA256Before=$hash; InfSHA256After=$hash }
    [IO.File]::WriteAllText($path, 'LAB_ONLY INF modifié')
    $rejected = $false
    try { & $guard } catch { $rejected = $_.Exception.Message -match 'INF non attribuable' }
    if (-not $rejected) { throw 'Un INF modifié après validation a été accepté.' }
    $source = [pscustomobject]@{ InfUnchanged=$false; InfSHA256Before=$hash; InfSHA256After=$hash }
    $rejected = $false
    try { & $guard } catch { $rejected = $_.Exception.Message -match 'INF non attribuable' }
    if (-not $rejected) { throw 'Une preuve de stabilité négative a été acceptée.' }
    $source = [pscustomobject]@{}
    $rejected = $false
    try { & $guard } catch { $rejected = $_.Exception.Message -match 'INF non attribuable' }
    if (-not $rejected) { throw 'Un ancien résumé sans empreinte INF a été accepté.' }
    'LAB_ONLY : INF stable accepté ; résumé absent, instabilité et modification ultérieure refusés.'
} finally {
    if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path }
    if (Test-Path -LiteralPath $build) { Remove-Item -LiteralPath $build }
}
