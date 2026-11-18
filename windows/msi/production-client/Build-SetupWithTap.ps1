#requires -Version 7.2
param(
    [Parameter(Mandatory)][string]$ClientMsi,
    [Parameter(Mandatory)][string]$TapMsi,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [Parameter(Mandatory)][ValidatePattern('^[0-9]+\.[0-9]+\.[0-9]+$')][string]$ProductVersion,
    [Parameter(Mandatory)][string]$WixExe,
    [Parameter(Mandatory)][string]$CertificatePath
)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '../../..')).Path
$client = (Resolve-Path -LiteralPath $ClientMsi).Path
$tap = (Resolve-Path -LiteralPath $TapMsi).Path
$wix = (Get-Item -LiteralPath $WixExe -ErrorAction Stop).FullName
$certificate = Get-Item -LiteralPath $CertificatePath
$clientSignature = Get-AuthenticodeSignature -LiteralPath $client
$tapSignature = Get-AuthenticodeSignature -LiteralPath $tap
$tapHash = (Get-FileHash -LiteralPath $tap).Hash
if ($clientSignature.Status -ne 'Valid' -or
    $clientSignature.SignerCertificate.Thumbprint -ne $certificate.Thumbprint) {
    throw 'The client MSI must have a valid signature from the selected signer.'
}
if ($tapHash -cne '33104DD02C48CBA172612882B1AF6276422B1B4340D4C9C84DD2AFB4B356FE9F' -or
    $tapSignature.Status -ne 'Valid' -or $tapSignature.SignerCertificate.Subject -notmatch 'CN=OpenVPN') {
    throw 'The official OpenVPN MSI with TAP-Windows6 9.27.0 is required.'
}
& python -B (Join-Path $PSScriptRoot 'Test-MsiTables.py') $client $ProductVersion
if ($LASTEXITCODE) { throw 'Client MSI contract check failed.' }

$out = [IO.Path]::GetFullPath($OutputDirectory)
if (-not $out.StartsWith((Join-Path $root '.codex/builds') + '\', [StringComparison]::OrdinalIgnoreCase) -or
    (Test-Path -LiteralPath $out)) {
    throw 'Use a fresh output directory under .codex/builds.'
}
New-Item -ItemType Directory -Path $out | Out-Null
$name = "Kermaria-VPN-Client-$ProductVersion-Setup-x64.exe"
$unsigned = Join-Path $out 'unsigned.exe'
$engine = Join-Path $out 'burn-engine.exe'
$bundle = Join-Path $out $name
$sign = Join-Path $root 'server/control-api/prod-standby-package/Sign-Artifacts.ps1'
$transform = Join-Path $out 'tap-only.mst'
& python -B (Join-Path $PSScriptRoot 'tap_feature_transform.py') $tap $out $wix
if ($LASTEXITCODE) { throw 'Cannot author the TAP-only installation transform.' }

Push-Location $out
try {
    foreach ($extension in @('WixToolset.Bal.wixext/5.0.2', 'WixToolset.Util.wixext/5.0.2')) {
        & $wix extension add $extension
        if ($LASTEXITCODE) { throw "Cannot resolve WiX extension $extension." }
    }
    # The WiX 5 Bal package uses the BootstrapperApplications assembly name.
    $extensions = Join-Path $out '.wix/extensions'
    $bal = Join-Path $extensions 'WixToolset.Bal.wixext/5.0.2/wixext5/WixToolset.BootstrapperApplications.wixext.dll'
    $util = Join-Path $extensions 'WixToolset.Util.wixext/5.0.2/wixext5/WixToolset.Util.wixext.dll'
    $arguments = @(
        'build', (Join-Path $PSScriptRoot 'SetupWithTap.wxs'), '-arch', 'x64',
        '-ext', $bal, '-ext', $util,
        '-d', "ClientMsi=$client", '-d', "TapMsi=$tap", '-d', "TapTransform=$transform",
        '-d', "ProductVersion=$ProductVersion",
        '-o', $unsigned
    )
    & $wix @arguments
    if ($LASTEXITCODE) { throw 'Bundle authoring failed.' }
    & $wix burn detach $unsigned -engine $engine
    if ($LASTEXITCODE) { throw 'Burn engine extraction failed.' }
    & $sign -CertificatePath $CertificatePath -ArtifactPath $engine | Out-Null
    & $wix burn reattach $unsigned -engine $engine -o $bundle
    if ($LASTEXITCODE) { throw 'Burn engine attachment failed.' }
    & $sign -CertificatePath $CertificatePath -ArtifactPath $bundle | Out-Null
} finally { Pop-Location }

$hash = (Get-FileHash -LiteralPath $bundle).Hash
[ordered]@{
    file = $name
    sha256 = $hash
    packagerCommit = (& git -C $root rev-parse HEAD).Trim()
    packagerSourceDirty = [bool]@(git -C $root status --porcelain -- $PSScriptRoot).Count
    clientMsiSha256 = (Get-FileHash -LiteralPath $client).Hash
    tapMsiSha256 = $tapHash
    tapTransformSha256 = (Get-FileHash -LiteralPath $transform).Hash
    tapDelivery = 'download_original_vendor_package'
    tapFeature = 'Drivers.TAPWindows6'
    nativeChainQualified = $false
} | ConvertTo-Json | Set-Content -LiteralPath ($bundle + '.provenance.json') -Encoding utf8NoBOM
"$hash  $name" | Set-Content -LiteralPath ($bundle + '.sha256') -Encoding ascii
$bundle
