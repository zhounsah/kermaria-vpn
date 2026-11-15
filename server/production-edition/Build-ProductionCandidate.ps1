param([Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{40}$')][string]$ExpectedCommit,
      [Parameter(Mandatory)][string]$WorkDirectory,[string]$CargoCacheDirectory)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'PackageInputs.ps1')
$root = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$identityPath = Join-Path $root 'shared/packaging/product-identity.json'
$identity = Get-Content -LiteralPath $identityPath -Raw | ConvertFrom-Json
if ($identity.schema -cne 'kermaria-product-identity-v1' -or $identity.displayName -cne 'Kermaria VPN' -or $identity.version -cne '1.0.0' -or $identity.tlsDataTcpPort -ne 9443 -or $identity.automaticPortFallback -ne $false -or $identity.renamesInstalledInstances -ne $false) { throw 'Product identity contract mismatch.' }
$work = [IO.Path]::GetFullPath($WorkDirectory)
$workParent = [IO.Path]::GetFullPath((Join-Path $root '.codex'))
if (-not $work.StartsWith($workParent + '\', [StringComparison]::OrdinalIgnoreCase) -or (Test-Path -LiteralPath $work)) { throw 'A fresh project-local .codex build directory is required.' }
& (Join-Path $PSScriptRoot 'Test-SourceGate.ps1') -ExpectedCommit $ExpectedCommit
New-Item -ItemType Directory -Path $work | Out-Null
$env:CARGO_TARGET_DIR = Join-Path $work 'cargo'
if($CargoCacheDirectory){
 $common=(& git -C $root rev-parse --path-format=absolute --git-common-dir).Trim()
 $allowed=Join-Path ([IO.Path]::GetDirectoryName($common)) '.codex'
 $cache=[IO.Path]::GetFullPath($CargoCacheDirectory)
 if(-not $cache.StartsWith($allowed+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'Cargo cache must stay under project .codex.'}
 $env:CARGO_TARGET_DIR=$cache
}
$env:DOTNET_CLI_HOME = Join-Path $work 'dotnet-home'
$env:TEMP = Join-Path $work 'tmp'; $env:TMP = $env:TEMP
New-Item -ItemType Directory -Force -Path $env:DOTNET_CLI_HOME,$env:TEMP | Out-Null
Push-Location $root
try {
    & "$env:USERPROFILE\.cargo\bin\cargo.exe" build -p kvp-server --bin kvp-server-production --release --locked --offline
    if ($LASTEXITCODE -ne 0) { throw 'Rust build failed.' }
    foreach ($item in @(
        @('server/production-edition/Host/ProductionHost.csproj','host'),
        @('server/control-api/Kermaria.ControlApi/Kermaria.ControlApi.csproj','api'),
        @('server/pki/CrlService/CrlService.csproj','crl'),
        @('shared/production-migration/Guard/Guard.csproj','guard'))) {
        & dotnet publish $item[0] -c Release -r win-x64 --self-contained true --artifacts-path (Join-Path $work ('artifacts-'+$item[1])) -o (Join-Path $work ('publish-'+$item[1])) -p:Version=1.0.0 -p:UseSharedCompilation=false
        if ($LASTEXITCODE -ne 0) { throw "Self-contained publication failed: $($item[1])" }
    }
    $web = Join-Path $work 'web'; New-Item -ItemType Directory $web | Out-Null
    foreach ($part in @('src','index.html','package.json','package-lock.json','tsconfig.json','vite.config.ts')) { Copy-Item -LiteralPath (Join-Path $root "server/web/$part") -Destination $web -Recurse }
    $env:npm_config_cache = Join-Path $work 'npm-cache'
    Push-Location $web
    try { & npm ci; if ($LASTEXITCODE -ne 0) { throw 'npm ci failed' }; & npm run build; if ($LASTEXITCODE -ne 0) { throw 'web build failed' } } finally { Pop-Location }
    $stage=Join-Path $work 'stage'; New-Item -ItemType Directory $stage | Out-Null
    foreach($part in @('host','api','crl','guard')) {
        $from=Join-Path $work "publish-$part"; $to=Join-Path $stage $part
        New-Item -ItemType Directory -Path $to | Out-Null
        foreach($file in Get-ChildItem -LiteralPath $from -File -Recurse | Where-Object {$_.Extension -ne '.pdb' -and $_.Name -ne 'appsettings.Development.json'}) {
            $relative=[IO.Path]::GetRelativePath($from,$file.FullName); $destination=Join-Path $to $relative
            New-Item -ItemType Directory -Force ([IO.Path]::GetDirectoryName($destination)) | Out-Null
            Copy-Item -LiteralPath $file.FullName -Destination $destination
        }
    }
    New-Item -ItemType Directory (Join-Path $stage 'engine') | Out-Null
    Copy-Item -LiteralPath (Join-Path $env:CARGO_TARGET_DIR 'release/kvp-server-production.exe') -Destination (Join-Path $stage 'engine')
    if (Test-Path (Join-Path $stage 'api/wwwroot')) { throw 'Unexpected existing web output' }
    Copy-Item -LiteralPath (Join-Path $web 'dist') -Destination (Join-Path $stage 'api/wwwroot') -Recurse
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'roles.json') -Destination $stage
    Copy-Item -LiteralPath $identityPath -Destination (Join-Path $stage 'product-identity.json')
    $installation=Join-Path $stage 'install';New-Item -ItemType Directory -Path $installation|Out-Null
    foreach($name in @('ServerInstallation.ps1','WindowsScm.ps1','Invoke-ServerInstallation.ps1')){Copy-Item -LiteralPath (Join-Path $PSScriptRoot "install/$name") -Destination $installation}
    foreach($name in @('Verify-ProductionBundle.ps1','ArchiveIntegrity.ps1')){Copy-Item -LiteralPath (Join-Path $PSScriptRoot $name) -Destination $installation}
    $owned = @(Get-ChildItem $stage -Recurse -File | Where-Object { $_.Name -match '^(kvp-server-production|Kermaria\..*|CrlService)\.(exe|dll)$' -or ($_.Extension -ceq '.ps1' -and $_.DirectoryName -ceq $installation) })
    if ($owned.Count -lt 5) { throw 'Expected owned binaries missing' }
    $certPath='Cert:\CurrentUser\My\77931DA59EA5084AA8538C084B816C2CBFEEA034'
    & (Join-Path $root 'server/control-api/prod-standby-package/Sign-Artifacts.ps1') -CertificatePath $certPath -ArtifactPath @($owned.FullName) | Out-Null
    $files=@(Get-ChildItem $stage -Recurse -File | Sort-Object FullName | ForEach-Object {
        $p=[IO.Path]::GetRelativePath($stage,$_.FullName).Replace('\','/')
        Assert-ProductionPackageInput -RelativePath $p -FullPath $_.FullName
        [ordered]@{path=$p;bytes=$_.Length;sha256=(Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()}
    })
    $tracked=@(& git -C $root ls-files); if($LASTEXITCODE -ne 0){throw 'Source inventory failed'}
    & (Join-Path $PSScriptRoot 'Test-SourceGate.ps1') -ExpectedCommit $ExpectedCommit
    $fingerprints=@($tracked | ForEach-Object { [ordered]@{path=$_;sha256=(Get-FileHash -LiteralPath (Join-Path $root $_) -Algorithm SHA256).Hash.ToLowerInvariant()} })
    $manifest=[ordered]@{schema='kermaria-server-production-candidate-v1';productName=$identity.displayName;installRoot=$identity.editions.server.installRoot;newDataRoot=$identity.editions.server.newDataRoot;existingDataRoots=$identity.existingDataRoots;scope='PRODUCTION_TARGET_CANDIDATE';version='1.0.0';sourceCommit=$ExpectedCommit;tunnelTcpPort=9443;automaticPortFallback=$false;installer='install/Invoke-ServerInstallation.ps1';requiredReceipt='kermaria-production-postcleanup-receipt-v2';legacyMsiHandling='DETECT_ONLY_NO_REMOVE_REPAIR_OR_REGISTRY_PURGE';nativeRuntimeReady=$false;deployment='NO_GO';dotnet='win-x64 self-contained';zipAuthenticode=$false;manifestDetachedCms=$true;sourceFingerprints=$fingerprints;files=$files}
    $manifest['installerPowerShellMinimum']='7.2'
    $manifest['nativeInstallerLifecycleQualified']=$false
    $manifestPath=Join-Path $stage 'manifest.json'; $json=$manifest | ConvertTo-Json -Depth 8
    [IO.File]::WriteAllText($manifestPath,$json,[Text.UTF8Encoding]::new($false))
    Add-Type -AssemblyName System.Security.Cryptography.Pkcs
    $cert=Get-Item -LiteralPath $certPath; $content=[Security.Cryptography.Pkcs.ContentInfo]::new([IO.File]::ReadAllBytes($manifestPath))
    $cms=[Security.Cryptography.Pkcs.SignedCms]::new($content,$true)
    $private=[Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($cert)
    if($null -eq $private){throw 'Expected existing RSA code-signing provider unavailable.'}
    try {
        $signer=[Security.Cryptography.Pkcs.CmsSigner]::new($cert)
        $signer.DigestAlgorithm=[Security.Cryptography.Oid]::new('2.16.840.1.101.3.4.2.1')
        $signer.PrivateKey=$private
        $signer.SignaturePadding=[Security.Cryptography.RSASignaturePadding]::Pkcs1
        $cms.ComputeSignature($signer); $cms.CheckSignature($false)
    } finally {$private.Dispose()}
    [IO.File]::WriteAllBytes((Join-Path $stage 'manifest.p7s'),$cms.Encode())
    $zip=Join-Path $work 'Kermaria-VPN-Server-1.0.0-win-x64-PRODUCTION_TARGET_CANDIDATE.zip'
    [IO.Compression.ZipFile]::CreateFromDirectory($stage,$zip)
    & (Join-Path $PSScriptRoot 'Verify-ProductionBundle.ps1') -Bundle $zip -ExpectedCommit $ExpectedCommit
    & (Join-Path $PSScriptRoot 'Test-SourceGate.ps1') -ExpectedCommit $ExpectedCommit
    [pscustomobject]@{bundle=$zip;sha256=(Get-FileHash $zip -Algorithm SHA256).Hash;scope='PRODUCTION_TARGET_CANDIDATE';nativeRuntimeReady=$false;deployment='NO_GO'}
} finally { Pop-Location }
