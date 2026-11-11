# LAB_ONLY : contrôle de fichiers explicites, sans installation, signature ou soumission.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$PackageDirectory,
    [Parameter(Mandatory)][ValidatePattern('^[0-9A-Fa-f]{64}$')][string]$ExpectedInfSha256,
    [Parameter(Mandatory)][ValidatePattern('^[0-9A-Fa-f]{64}$')][string]$ExpectedSysSha256,
    [Parameter(Mandatory)][ValidatePattern('^[0-9A-Fa-f]{64}$')][string]$ExpectedCatSha256,
    [ValidateSet("Standard","ManagedDataTrial")][string]$Variant = "Standard",
    [string]$SignToolPath,
    [ValidatePattern('^2:10\.0\.[0-9]+$')][string]$TargetVersion
)
$ErrorActionPreference = 'Stop'
function Get-AttestationEkuIndicator([bool]$HasSigner, [bool]$EkuRead, [string[]]$Oids) {
    if (-not $HasSigner) { return 'SIGNATAIRE_ABSENT' }
    if (-not $EkuRead) { return 'INDETERMINE' }
    if ($Oids -contains '1.3.6.1.4.1.311.10.3.5.1') { return 'ATTESTATION_EKU_OBSERVE' }
    return 'ATTESTATION_EKU_NON_OBSERVE'
}
if ([bool]$SignToolPath -ne [bool]$TargetVersion) {
    throw 'Fournir ensemble SignToolPath et TargetVersion, ou aucun des deux.'
}
$directory = Get-Item -LiteralPath $PackageDirectory -Force
if (-not $directory.PSIsContainer -or ($directory.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'Le paquet doit être un répertoire explicite sans point de réanalyse.'
}
$items = @(Get-ChildItem -LiteralPath $directory.FullName -Force -Recurse)
if (@($items | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint }).Count -ne 0) {
    throw 'Un point de réanalyse est interdit dans le paquet.'
}
if (@($items | Where-Object { -not $_.PSIsContainer -and ($_.Name -match '(?i)DataCandidate' -or $_.Extension -ieq '.obj') }).Count -ne 0) {
    throw 'Un fichier candidat ou objet est présent dans le paquet standard.'
}
$baseName = if ($Variant -eq 'ManagedDataTrial') { 'KermariaVpnLabManagedDataTrial' } else { 'KermariaVpnLab' }
$sysName = if ($Variant -eq 'ManagedDataTrial') { 'KermariaVpnLabManagedDataTrial' } else { 'KermariaVpnLabScaffold' }
$expected = @(
    @{ Name = "$baseName.inf"; Hash = $ExpectedInfSha256 },
    @{ Name = "$sysName.sys"; Hash = $ExpectedSysSha256 },
    @{ Name = "$baseName.cat"; Hash = $ExpectedCatSha256 }
)
$files = foreach ($entry in $expected) {
    $matches = @($items | Where-Object { -not $_.PSIsContainer -and $_.Name -ieq $entry.Name })
    if ($matches.Count -ne 1 -or $matches[0].DirectoryName -ine $directory.FullName) {
        throw "Fichier attendu absent, dupliqué ou hors racine : $($entry.Name)"
    }
    $actual = (Get-FileHash -LiteralPath $matches[0].FullName -Algorithm SHA256).Hash
    if ($actual -ine $entry.Hash) { throw "Empreinte différente : $($entry.Name)" }
    [pscustomobject]@{ Name = $entry.Name; Path = $matches[0].FullName; SHA256 = $actual; Length = $matches[0].Length }
}
$unexpected = @($items | Where-Object {
    -not $_.PSIsContainer -and $_.Extension -in @('.inf', '.sys', '.cat') -and
    $_.Name -notin $expected.Name
})
if ($unexpected.Count -ne 0) { throw 'Autre INF, SYS ou CAT présent : paquet ambigu.' }
$inf = $files | Where-Object Name -eq "$baseName.inf"
$sys = $files | Where-Object Name -eq "$sysName.sys"
$cat = $files | Where-Object Name -eq "$baseName.cat"
$infText = Get-Content -LiteralPath $inf.Path -Raw
$catalogPattern = '(?im)^\s*CatalogFile\s*=\s*' + [regex]::Escape("$baseName.cat") + '\s*$'
$binaryPattern = '(?im)^\s*ServiceBinary\s*=\s*%13%\\' + [regex]::Escape("$sysName.sys") + '\s*$'
if ($infText -notmatch $catalogPattern -or $infText -notmatch $binaryPattern) {
    throw 'INF incompatible avec le SYS ou le catalogue de la variante.'
}
$catalogSignature = Get-AuthenticodeSignature -LiteralPath $cat.Path
$signatureStatus = $catalogSignature.Status.ToString()
$ekuOids = @()
$ekuRead = $false
if ($null -ne $catalogSignature.SignerCertificate) {
    try {
        $extensions = @($catalogSignature.SignerCertificate.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.37' })
        if ($extensions.Count -gt 0) {
            foreach ($extension in $extensions) {
                $eku = [Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($extension, $extension.Critical)
                $ekuOids += @($eku.EnhancedKeyUsages | ForEach-Object { $_.Value })
            }
            $ekuRead = $true
        }
    } catch {
        $ekuOids = @()
        $ekuRead = $false
    }
}
$attestationIndicator = Get-AttestationEkuIndicator -HasSigner ($null -ne $catalogSignature.SignerCertificate) -EkuRead $ekuRead -Oids $ekuOids
$checks = @()
$toolInfo = $null
if ($SignToolPath) {
    $tool = Get-Item -LiteralPath $SignToolPath -Force
    if ($tool.PSIsContainer -or $tool.Name -ine 'signtool.exe' -or ($tool.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'SignTool doit être un signtool.exe explicite sans point de réanalyse.'
    }
    $toolStatus = (Get-AuthenticodeSignature -LiteralPath $tool.FullName).Status.ToString()
    if ($toolStatus -ne 'Valid') { throw 'La signature Authenticode de SignTool est invalide ou indisponible.' }
    $toolInfo = [pscustomobject]@{ SHA256 = (Get-FileHash -LiteralPath $tool.FullName -Algorithm SHA256).Hash; Version = $tool.VersionInfo.FileVersion; AuthenticodeStatus = $toolStatus }
    foreach ($request in @(
        @{ Name = 'CAT_KP'; Arguments = @('verify', '/v', '/kp', $cat.Path) },
        @{ Name = 'INF_KP'; Arguments = @('verify', '/v', '/kp', '/c', $cat.Path, $inf.Path) },
        @{ Name = 'SYS_KP'; Arguments = @('verify', '/v', '/kp', '/c', $cat.Path, $sys.Path) },
        @{ Name = 'INF_TARGET'; Arguments = @('verify', '/v', '/o', $TargetVersion, '/c', $cat.Path, $inf.Path) },
        @{ Name = 'SYS_TARGET'; Arguments = @('verify', '/v', '/o', $TargetVersion, '/c', $cat.Path, $sys.Path) }
    )) {
        $arguments = $request.Arguments
        $previousPreference = $ErrorActionPreference
        try {
            $ErrorActionPreference = 'Continue'
            $output = @(& $tool.FullName @arguments 2>&1 | ForEach-Object { $_.ToString() })
            $exitCode = $LASTEXITCODE
        } finally {
            $ErrorActionPreference = $previousPreference
        }
        $checks += [pscustomobject]@{ File = $request.Name; ExitCode = $exitCode; Output = $output }
    }
}
foreach ($file in $files) {
    if ((Get-FileHash -LiteralPath $file.Path -Algorithm SHA256).Hash -ine $file.SHA256) {
        throw "Fichier modifié pendant le contrôle : $($file.Name)"
    }
}
[pscustomobject]@{
    Mode = 'LAB_ONLY'
    Variant = $Variant
    Files = @($files | Select-Object Name, SHA256, Length)
    CatalogAuthenticodeStatus = $signatureStatus
    CatalogSignerEkuOids = $ekuOids
    CatalogAttestationEkuIndicator = $attestationIndicator
    SignTool = $toolInfo
    TargetVersion = if ($SignToolPath) { $TargetVersion } else { $null }
    SignatureVerification = if ($SignToolPath) { 'EXECUTEE' } else { 'NON_EXECUTEE' }
    SignatureChecks = $checks
    SignatureChecksSucceeded = ($signatureStatus -eq 'Valid' -and $checks.Count -eq 5 -and @($checks | Where-Object ExitCode -ne 0).Count -eq 0)
    Qualification = 'NON_ETABLIE'
}
