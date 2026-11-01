# Tests de refus avec fichiers factices ; aucune signature ni installation.
$ErrorActionPreference = 'Stop'
$root = Join-Path ([IO.Path]::GetTempPath()) ('kvp-package-preflight-' + [guid]::NewGuid().ToString('N'))
$script = Join-Path $PSScriptRoot '..\verifier-paquet-lecture-seule.ps1'
New-Item -ItemType Directory -Path $root | Out-Null
try {
    $inf = Join-Path $root 'KermariaVpnLab.inf'
    $sys = Join-Path $root 'KermariaVpnLabScaffold.sys'
    $cat = Join-Path $root 'KermariaVpnLab.cat'
    [IO.File]::WriteAllText($inf, "CatalogFile=KermariaVpnLab.cat`nServiceBinary=%13%\KermariaVpnLabScaffold.sys`n")
    [IO.File]::WriteAllText($sys, 'LAB_ONLY fake sys')
    [IO.File]::WriteAllText($cat, 'LAB_ONLY fake cat')
    $args = @{
        PackageDirectory = $root
        ExpectedInfSha256 = (Get-FileHash -LiteralPath $inf -Algorithm SHA256).Hash
        ExpectedSysSha256 = (Get-FileHash -LiteralPath $sys -Algorithm SHA256).Hash
        ExpectedCatSha256 = (Get-FileHash -LiteralPath $cat -Algorithm SHA256).Hash
    }
    $result = & $script @args
    if ($result.SignatureVerification -ne 'NON_EXECUTEE' -or $result.SignatureChecksSucceeded -or
        $result.Qualification -ne 'NON_ETABLIE' -or $result.Files.Count -ne 3) { throw 'État non signé incorrect.' }
    $bad = $args.Clone(); $bad.ExpectedSysSha256 = '0' * 64
    $rejected = $false
    try { & $script @bad | Out-Null } catch { $rejected = $_.Exception.Message -match 'Empreinte différente' }
    if (-not $rejected) { throw 'Empreinte incorrecte non refusée.' }
    $candidate = Join-Path $root 'KermariaVpnLabDataCandidate.sys'
    [IO.File]::WriteAllText($candidate, 'LAB_ONLY candidate')
    $rejected = $false
    try { & $script @args | Out-Null } catch { $rejected = $_.Exception.Message -match 'candidat ou objet' }
    if (-not $rejected) { throw 'Candidat non refusé.' }
    Remove-Item -LiteralPath $candidate
    $object = Join-Path $root 'sample.obj'
    [IO.File]::WriteAllText($object, 'LAB_ONLY object')
    $rejected = $false
    try { & $script @args | Out-Null } catch { $rejected = $_.Exception.Message -match 'candidat ou objet' }
    if (-not $rejected) { throw 'Objet non refusé.' }
    Remove-Item -LiteralPath $object
    $extra = Join-Path $root 'other.sys'
    [IO.File]::WriteAllText($extra, 'LAB_ONLY extra')
    $rejected = $false
    try { & $script @args | Out-Null } catch { $rejected = $_.Exception.Message -match 'paquet ambigu' }
    if (-not $rejected) { throw 'SYS supplémentaire non refusé.' }
    Remove-Item -LiteralPath $extra
    $nested = Join-Path $root 'nested'
    New-Item -ItemType Directory -Path $nested | Out-Null
    Copy-Item -LiteralPath $sys -Destination (Join-Path $nested 'KermariaVpnLabScaffold.sys')
    $rejected = $false
    try { & $script @args | Out-Null } catch { $rejected = $_.Exception.Message -match 'dupliqué' }
    if (-not $rejected) { throw 'SYS dupliqué non refusé.' }
    Remove-Item -LiteralPath (Join-Path $nested 'KermariaVpnLabScaffold.sys')
    Remove-Item -LiteralPath $nested
    [IO.File]::WriteAllText($inf, "CatalogFile=KermariaVpnLab.cat`nServiceBinary=%13%\Other.sys`n")
    $badInf = $args.Clone(); $badInf.ExpectedInfSha256 = (Get-FileHash -LiteralPath $inf -Algorithm SHA256).Hash
    $rejected = $false
    try { & $script @badInf | Out-Null } catch { $rejected = $_.Exception.Message -match 'INF incompatible' }
    if (-not $rejected) { throw 'INF incohérent non refusé.' }
    'OK : précontrôle non signé, empreinte incorrecte, candidat, objet, SYS supplémentaire ou dupliqué et INF incohérent.'
} finally {
    foreach ($name in @('KermariaVpnLab.inf', 'KermariaVpnLabScaffold.sys', 'KermariaVpnLab.cat', 'KermariaVpnLabDataCandidate.sys', 'sample.obj', 'other.sys')) {
        $path = Join-Path $root $name
        if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path }
    }
    $nested = Join-Path $root 'nested'
    $nestedSys = Join-Path $nested 'KermariaVpnLabScaffold.sys'
    if (Test-Path -LiteralPath $nestedSys) { Remove-Item -LiteralPath $nestedSys }
    if (Test-Path -LiteralPath $nested) { Remove-Item -LiteralPath $nested }
    if (Test-Path -LiteralPath $root) { Remove-Item -LiteralPath $root }
}
