param(
    [Parameter(Mandatory)][string] $OutputDirectory,
    [Parameter(Mandatory)][string] $WixExe,
    [Parameter(Mandatory)][string] $CertificatePath
)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '../../..')).Path
if ($CertificatePath -notmatch '^Cert:\\(CurrentUser|LocalMachine)\\My\\[A-Fa-f0-9]{40}$') { throw 'Certificat de signature explicite requis.' }
if (@(& git -C $root status --porcelain --untracked-files=no).Count -ne 0 -or $LASTEXITCODE -ne 0) { throw 'Construire depuis des sources suivies propres.' }
$output = [IO.Path]::GetFullPath($OutputDirectory)
if (Test-Path -LiteralPath $output) { throw 'Répertoire de sortie neuf requis.' }
if (-not (Test-Path -LiteralPath $WixExe -PathType Leaf)) { throw 'WiX introuvable.' }
New-Item -ItemType Directory -Path $output | Out-Null
$payload = Join-Path $output 'payload'
& dotnet publish (Join-Path $root 'windows/client/Kermaria.Client.ProdStandby/Kermaria.Client.ProdStandby.csproj') -c Release -r win-x64 --self-contained true -p:DebugSymbols=false -p:DebugType=None -o $payload
if ($LASTEXITCODE -ne 0) { throw 'Publication WPF échouée.' }
$exe = Join-Path $payload 'Kermaria.Client.ProdStandby.exe'
$dll = Join-Path $payload 'Kermaria.Client.ProdStandby.dll'
& (Join-Path $root 'server/control-api/prod-standby-package/Sign-Artifacts.ps1') -CertificatePath $CertificatePath -ArtifactPath @($exe, $dll) | Out-Null
if ($LASTEXITCODE -and $LASTEXITCODE -ne 0) { throw 'Signature des binaires échouée.' }
$payloadWxs = Join-Path $output 'Payload.wxs'
& python (Join-Path $PSScriptRoot 'payload.py') $payload $payloadWxs
if ($LASTEXITCODE -ne 0) { throw 'Inventaire WiX échoué.' }
$name = 'Kermaria-VPN-Client-PROD-STANDBY-0.1.1.msi'
$msi = Join-Path $output $name
& $WixExe build (Join-Path $PSScriptRoot 'Package.wxs') (Join-Path $PSScriptRoot 'PassiveWizard.wxs') $payloadWxs -ext WixToolset.UI.wixext -loc (Join-Path $PSScriptRoot 'fr-FR.wxl') -culture fr-FR -arch x64 -d 'MsiVersion=0.1.1' -d "UiAssetDirectory=$(Join-Path $PSScriptRoot 'assets')" -o $msi
if ($LASTEXITCODE -ne 0) { throw 'Compilation MSI échouée.' }
$certificate = Get-Item -LiteralPath $CertificatePath -ErrorAction Stop
$signed = Set-AuthenticodeSignature -LiteralPath $msi -Certificate $certificate -HashAlgorithm SHA256
if ($signed.Status -ne 'Valid' -or $signed.SignerCertificate.Thumbprint -ne $certificate.Thumbprint) { throw 'Signature MSI invalide.' }
$files = @(Get-ChildItem -LiteralPath $payload -Recurse -File | Sort-Object FullName | ForEach-Object {
    [ordered]@{ path = [IO.Path]::GetRelativePath($payload, $_.FullName).Replace('\\','/'); sha256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash }
})
$manifest = [ordered]@{
    schema = 1; scope = 'PROD_STANDBY'; source_commit = (& git -C $root rev-parse HEAD)
    product_version = '0.1.1'; architecture = 'win-x64'; self_contained = $true
    installer_ui = 'KermariaPassiveUI'; installer_culture = 'fr-FR'
    driver_included = $false; service_included = $false; updater_included = $false
    executable = 'Kermaria.Client.ProdStandby.exe'; signer_thumbprint = $certificate.Thumbprint
    msi = $name; msi_sha256 = (Get-FileHash -LiteralPath $msi -Algorithm SHA256).Hash
    files = $files
}
$manifest | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $output 'manifest.json') -Encoding utf8
Get-AuthenticodeSignature -LiteralPath $exe, $dll, $msi | Select-Object Path, Status, @{n='SignerThumbprint';e={$_.SignerCertificate.Thumbprint}}
Get-FileHash -LiteralPath $msi -Algorithm SHA256
