param(
    [Parameter(Mandatory)][ValidateSet('server','client')][string]$Role,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [string]$CertificatePath,
    [switch]$CandidateRemoteSigning,
    [Parameter(Mandatory)][string]$PkiPublishDirectory,
    [string]$ApiPublishDirectory,
    [string]$QuicPackageDirectory,
    [string]$CrlPublishDirectory,
    [string]$ClientMsiPath,
    [switch]$BetaClient,
    [switch]$AllowDirtyCandidate
)
$ErrorActionPreference='Stop'
if($BetaClient -and $Role -ne 'client'){throw 'BetaClient est réservé au paquet client.'}
$source=(Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$dirty=@(& git -C $source status --porcelain --untracked-files=no)
if($LASTEXITCODE -ne 0 -or ($dirty.Count -and -not $AllowDirtyCandidate)){throw 'Sources suivies non propres ; candidat de développement explicite requis.'}
$output=[IO.Path]::GetFullPath($OutputDirectory)
if((Test-Path -LiteralPath $output) -or (Test-Path -LiteralPath ($output+'.zip'))){throw 'Destination neuve requise.'}
$cert=if($CandidateRemoteSigning){[pscustomobject]@{Thumbprint='9D8998402356D0CA68ADFD4A3BF4738328B2E5F4'}}else{Get-Item -LiteralPath $CertificatePath}
New-Item -ItemType Directory -Path $output|Out-Null
function Copy-Published([string]$Path,[string]$Name) {
    if(-not $Path -or -not(Test-Path -LiteralPath $Path -PathType Container)){throw 'Publication requise absente.'}
    foreach($item in Get-ChildItem -LiteralPath $Path -Recurse -Force) {
        if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Publication redirigée refusée.'}
        if(-not $item.PSIsContainer -and $item.Name -match '(?i)\.pfx$|\.cred\.xml$|password\.txt$|(-key|private)\.(der|pem|bin)$'){throw 'Matériel privé dans une publication ; paquet refusé.'}
    }
    $destination=Join-Path $output $Name
    New-Item -ItemType Directory -Path $destination|Out-Null
    Get-ChildItem -LiteralPath $Path -Force|Copy-Item -Destination $destination -Recurse
}
Copy-Published $PkiPublishDirectory 'pki'
if($Role -eq 'server') {
    Copy-Published $ApiPublishDirectory 'api';Copy-Published $QuicPackageDirectory 'quic';Copy-Published $CrlPublishDirectory 'crl'
    # The active candidate serves wwwroot. Keep the shared console available for both service modes.
    $consoleSource=Join-Path $output 'api\wwwroot-prod-standby'
    if(-not(Test-Path -LiteralPath (Join-Path $consoleSource 'index.html') -PathType Leaf)){throw 'Console administrative absente du paquet API.'}
    $consoleTarget=Join-Path $output 'api\wwwroot'
    if(-not(Test-Path -LiteralPath $consoleTarget)){New-Item -ItemType Directory $consoleTarget|Out-Null}
    Get-ChildItem -LiteralPath $consoleSource -Force|Copy-Item -Destination $consoleTarget -Recurse -Force
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'Install-CandidateServer.ps1') -Destination $output
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'Uninstall-CandidateServer.ps1') -Destination $output
} else {
    if(-not $ClientMsiPath -or -not(Test-Path -LiteralPath $ClientMsiPath -PathType Leaf)){throw 'MSI client requis.'}
    if($CandidateRemoteSigning){& (Join-Path $source 'lab/v2-13/Invoke-CandidateSigning.ps1') -RootDirectory (Split-Path $ClientMsiPath) -ArtifactPath @($ClientMsiPath) -VerifyOnly|Out-Null}
    else{$msi=Get-AuthenticodeSignature -LiteralPath $ClientMsiPath;if($msi.Status -ne 'Valid' -or $msi.SignerCertificate.Thumbprint -ne $cert.Thumbprint){throw 'MSI client non signé par le signataire approuvé.'}}
    Copy-Item -LiteralPath $ClientMsiPath -Destination $output
    if($BetaClient) {
        $buildPath=Join-Path (Split-Path -Parent $ClientMsiPath) 'manifest.json'
        $build=Get-Content -LiteralPath $buildPath -Raw -Encoding UTF8|ConvertFrom-Json
        if($build.schema -ne 1 -or $build.product_version -notin @('0.4.1','0.4.2','0.5.0','0.5.1') -or $build.msi -cne [IO.Path]::GetFileName($ClientMsiPath) -or
           $build.msi_sha256 -ine (Get-FileHash -LiteralPath $ClientMsiPath).Hash -or $build.source_commit -cnotmatch '^[0-9a-f]{40}$' -or
           $build.source_worktree_dirty -ne $false){throw 'Provenance du MSI bêta absente ou incohérente.'}
        Copy-Item -LiteralPath $buildPath -Destination (Join-Path $output 'client-build.json')
        foreach($name in @('Install-BetaClient.ps1','Prepare-BetaClientRequest.ps1','README-BetaClient.md')) {
            Copy-Item -LiteralPath (Join-Path $PSScriptRoot $name) -Destination $output
        }
    }else{Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'Install-CandidateClient.ps1') -Destination $output}
}
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'Common.ps1') -Destination $output
if($BetaClient) {
    foreach($scriptFile in Get-ChildItem -LiteralPath $output -File -Filter '*.ps1') {
        [IO.File]::WriteAllText($scriptFile.FullName,[IO.File]::ReadAllText($scriptFile.FullName,[Text.Encoding]::UTF8),[Text.UTF8Encoding]::new($true))
    }
}
if($CandidateRemoteSigning){Copy-Item -LiteralPath (Join-Path $source '../mission-v2-13/public/candidate-code-signer.cer') -Destination (Join-Path $output 'code-signer-public.cer')}
else{Export-Certificate -Cert $cert -FilePath (Join-Path $output 'code-signer-public.cer')|Out-Null}
$owned=@(Get-ChildItem -LiteralPath $output -Recurse -File|Where-Object {
    $_.Extension -eq '.ps1' -or ($_.Extension -in @('.exe','.dll') -and ($_.Name -like 'Kermaria.*' -or $_.Name -like 'CrlService.*' -or $_.Name -eq 'kvp-server-active.exe'))
})
if($CandidateRemoteSigning){
    $toVerify=@($owned|Where-Object {(Get-AuthenticodeSignature -LiteralPath $_.FullName).SignerCertificate.Thumbprint -eq $cert.Thumbprint})
    if($toVerify.Count){& (Join-Path $source 'lab/v2-13/Invoke-CandidateSigning.ps1') -RootDirectory $output -ArtifactPath @($toVerify.FullName) -VerifyOnly|Out-Null}
    $toSign=@($owned|Where-Object {(Get-AuthenticodeSignature -LiteralPath $_.FullName).SignerCertificate.Thumbprint -ne $cert.Thumbprint})
    if($toSign.Count){& (Join-Path $source 'lab/v2-13/Invoke-CandidateSigning.ps1') -RootDirectory $output -ArtifactPath @($toSign.FullName)|Out-Null}
}else{
    $toSign=@($owned|Where-Object {$sig=Get-AuthenticodeSignature -LiteralPath $_.FullName;$sig.Status -ne 'Valid' -or $sig.SignerCertificate.Thumbprint -ne $cert.Thumbprint})
    if($toSign.Count){& (Join-Path $source 'server/control-api/prod-standby-package/Sign-Artifacts.ps1') -CertificatePath $CertificatePath -ArtifactPath @($toSign.FullName)|Out-Null}
}
if($Role -eq 'server') {
    # Authenticode changes bytes. Seal the nested QUIC manifest only after signing.
    $quicRoot=Join-Path $output 'quic'
    $quicSourcePath=Join-Path $quicRoot 'source.json'
    $quicSource=Get-Content -LiteralPath $quicSourcePath -Raw|ConvertFrom-Json
    if($quicSource.schema -ne 1 -or $quicSource.mode -cne 'ACTIVE_CANDIDATE' -or $quicSource.source_commit -cnotmatch '^[0-9a-f]{40}$'){throw 'Provenance QUIC invalide.'}
    $quicSource.signer_thumbprint=$cert.Thumbprint
    $quicSource|ConvertTo-Json|Set-Content -LiteralPath $quicSourcePath -Encoding utf8
    $quicFiles=@(Get-ChildItem -LiteralPath $quicRoot -Recurse -File|Where-Object Name -ne 'manifest.json'|Sort-Object FullName|ForEach-Object {
        [ordered]@{Path=[IO.Path]::GetRelativePath($quicRoot,$_.FullName);SHA256=(Get-FileHash -LiteralPath $_.FullName).Hash}
    })
    $quicFiles|ConvertTo-Json -Depth 4|Set-Content -LiteralPath (Join-Path $quicRoot 'manifest.json') -Encoding utf8
}
$ownedSet=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach($file in $owned){$null=$ownedSet.Add($file.FullName)}
$files=@(Get-ChildItem -LiteralPath $output -Recurse -File|Sort-Object FullName|ForEach-Object {
    [ordered]@{path=[IO.Path]::GetRelativePath($output,$_.FullName).Replace('\','/');bytes=$_.Length;sha256=(Get-FileHash -LiteralPath $_.FullName).Hash;codeSigned=($ownedSet.Contains($_.FullName) -or $_.Extension -eq '.msi')}
})
$body=[ordered]@{schema='kermaria-candidate-package-v1';scope='PREPRODUCTION_CANDIDATE';role=$Role;sourceCommit=(& git -C $source rev-parse HEAD).Trim();sourceTrackedDirty=($dirty.Count -gt 0);codeSignerThumbprint=$cert.Thumbprint;privateConfigurationIncluded=$false;files=$files}
if($Role -eq 'client'){$body.clientMsi=[IO.Path]::GetFileName($ClientMsiPath)}
$manifest=Join-Path $output 'manifest.json'
$body|ConvertTo-Json -Depth 7|Set-Content -LiteralPath $manifest -Encoding utf8
if($CandidateRemoteSigning){& (Join-Path $source 'lab/v2-13/Sign-CandidateManifest.ps1') -ManifestPath $manifest -SignaturePath (Join-Path $output 'manifest.p7s')|Out-Null}
else{& (Join-Path $source 'lab/v2-12/Sign-DeliveryManifest.ps1') -ManifestPath $manifest -CertificatePath $CertificatePath -SignaturePath (Join-Path $output 'manifest.p7s')|Out-Null}
Compress-Archive -LiteralPath $output -DestinationPath ($output+'.zip')
[pscustomobject]@{role=$Role;scope='PREPRODUCTION_CANDIDATE';zip=$output+'.zip';sha256=(Get-FileHash -LiteralPath ($output+'.zip')).Hash;files=$files.Count;sourceTrackedDirty=($dirty.Count -gt 0)}
