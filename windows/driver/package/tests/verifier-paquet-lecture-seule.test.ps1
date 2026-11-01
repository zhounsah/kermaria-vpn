# Tests de refus avec fichiers factices ; aucune signature ni installation.
$ErrorActionPreference = 'Stop'
$root = Join-Path ([IO.Path]::GetTempPath()) ('kvp-package-preflight-' + [guid]::NewGuid().ToString('N'))
$script = Join-Path $PSScriptRoot '..\verifier-paquet-lecture-seule.ps1'
$tokens = $null; $errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile((Resolve-Path -LiteralPath $script).Path, [ref]$tokens, [ref]$errors)
if ($errors.Count -ne 0) { throw 'Syntaxe du précontrôle invalide.' }
$function = $ast.Find({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Get-AttestationEkuIndicator' }, $true)
if ($null -eq $function) { throw 'Indicateur EKU absent.' }
Invoke-Expression $function.Extent.Text
$syntheticOids = [Security.Cryptography.OidCollection]::new()
[void]$syntheticOids.Add([Security.Cryptography.Oid]::new('1.3.6.1.4.1.311.10.3.5.1'))
$syntheticEku = [Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($syntheticOids, $false)
$decodedEku = [Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($syntheticEku, $syntheticEku.Critical)
if (@($decodedEku.EnhancedKeyUsages | Where-Object Value -eq '1.3.6.1.4.1.311.10.3.5.1').Count -ne 1) {
    throw 'Décodage EKU synthétique impossible.'
}
if ((Get-AttestationEkuIndicator -HasSigner $false -EkuRead $false -Oids @()) -ne 'SIGNATAIRE_ABSENT' -or
    (Get-AttestationEkuIndicator -HasSigner $true -EkuRead $false -Oids @()) -ne 'INDETERMINE' -or
    (Get-AttestationEkuIndicator -HasSigner $true -EkuRead $true -Oids @('1.3.6.1.4.1.311.10.3.5','1.3.6.1.4.1.311.10.3.5.1')) -ne 'ATTESTATION_EKU_OBSERVE' -or
    (Get-AttestationEkuIndicator -HasSigner $true -EkuRead $true -Oids @('1.3.6.1.4.1.311.10.3.5')) -ne 'ATTESTATION_EKU_NON_OBSERVE') {
    throw 'Indicateur EKU incohérent.'
}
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
        $result.Qualification -ne 'NON_ETABLIE' -or $result.Files.Count -ne 3 -or
        $result.CatalogAttestationEkuIndicator -ne 'SIGNATAIRE_ABSENT') { throw 'État non signé incorrect.' }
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
    'OK : indicateur EKU synthétique, précontrôle non signé et refus des paquets incohérents.'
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
