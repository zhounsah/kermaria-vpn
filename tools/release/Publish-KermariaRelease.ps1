#requires -Version 7.2
[CmdletBinding()]
param([Parameter(Mandatory)][ValidatePattern('^\d+\.\d+\.\d+$')][string]$Version,
 [Parameter(Mandatory)][string]$ClientDirectory,[Parameter(Mandatory)][string]$ServerBundle,
 [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{40}$')][string]$ExpectedSourceCommit,
 [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$ExpectedClientSha256,
 [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$ExpectedClientManifestSha256,
 [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$ExpectedServerSha256,
 [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$ExpectedSignerCertificateSha256,
 [Parameter(Mandatory)][ValidatePattern('^Cert:\\(CurrentUser|LocalMachine)\\My\\[A-Fa-f0-9]{40}$')][string]$CodeSigningCertificatePath,
 [Parameter(Mandatory)][string]$QualificationRecord,[Parameter(Mandatory)][string]$SourceRoot,
 [Parameter(Mandatory)][string]$ReleaseRoot,[switch]$RequireProduction)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'ReleaseCommon.ps1')
if(-not $IsWindows){throw 'Windows signing and Windows Installer inspection required'}
$source=Assert-KvpLocalPath ([IO.Path]::GetFullPath($SourceRoot));$clientRoot=Assert-KvpLocalPath ([IO.Path]::GetFullPath($ClientDirectory))
$server=Assert-KvpLocalPath ([IO.Path]::GetFullPath($ServerBundle));$releaseParent=Assert-KvpLocalPath ([IO.Path]::GetFullPath($ReleaseRoot))
$common=(& git -C $source rev-parse --path-format=absolute --git-common-dir).Trim()
if($LASTEXITCODE -ne 0){throw 'Cannot identify official repository root'}
$publisherCommon=(& git -C $PSScriptRoot rev-parse --path-format=absolute --git-common-dir).Trim()
if($LASTEXITCODE -ne 0 -or [IO.Path]::GetFullPath($common) -ine [IO.Path]::GetFullPath($publisherCommon)){throw 'Source and publisher must belong to the same official repository'}
$official=Assert-KvpLocalPath ([IO.Path]::GetDirectoryName($common))
if($releaseParent -ine (Join-Path $official 'Releases')){throw 'Canonical output must be the official repository root Releases directory'}
$archiveRoot=Get-KvpChild $releaseParent 'Archives/Ensembles'
$final=Get-KvpChild $archiveRoot "Kermaria VPN $Version"
$clientName="Kermaria-VPN-Client-$Version-x64.msi";$serverName="Kermaria-VPN-Server-$Version-x64.zip"
$editionFiles=@(
    @{Name=$clientName;Destination=(Get-KvpChild $releaseParent "Client/$Version/Qualification/$clientName");Sha256=$ExpectedClientSha256}
    @{Name=$serverName;Destination=(Get-KvpChild $releaseParent "Serveur/$Version/Qualification/$serverName");Sha256=$ExpectedServerSha256}
)
function Publish-EditionFiles([string]$VerifiedDirectory) {
    foreach($file in $editionFiles){
        $destination=$file.Destination
        if(Test-Path -LiteralPath $destination){
            if((Get-KvpSha $destination) -ine $file.Sha256){throw "Existing edition file differs: $destination"}
            continue
        }
        $directory=[IO.Path]::GetDirectoryName($destination)
        New-Item -ItemType Directory -Path $directory -Force|Out-Null
        $pending=Get-KvpChild $directory ('.staging-'+[Guid]::NewGuid().ToString('N'))
        [IO.File]::Copy((Get-KvpChild $VerifiedDirectory $file.Name),$pending,$false)
        try{
            if((Get-KvpSha $pending) -ine $file.Sha256){throw "Edition file integrity verification failed: $destination"}
            [IO.File]::Move($pending,$destination)
        }finally{
            if([IO.File]::Exists($pending)){[IO.File]::Delete($pending)}
        }
    }
}
$locks=[Collections.Generic.List[IO.FileStream]]::new();$mutex=$null;$ownedMutex=$false
try {
    foreach($path in (Join-Path $clientRoot 'manifest.json'),$server,(Assert-KvpLocalPath ([IO.Path]::GetFullPath($QualificationRecord)))){$locks.Add([IO.File]::Open($path,'Open','Read','Read'))}
    if((Get-KvpSha (Join-Path $clientRoot 'manifest.json')) -ine $ExpectedClientManifestSha256){throw 'Pinned client build manifest mismatch'}
    $client=Read-KvpJson ([IO.File]::ReadAllBytes((Join-Path $clientRoot 'manifest.json')))
    if($client.msi.Contains('/') -or $client.msi.Contains('\')){throw 'Client manifest MSI must be a leaf name'}
    $msi=Get-KvpChild $clientRoot $client.msi;$locks.Add([IO.File]::Open($msi,'Open','Read','Read'))
    if((Get-KvpSha $msi) -ine $ExpectedClientSha256 -or $client.msi_sha256 -ine $ExpectedClientSha256 -or (Get-KvpSha $server) -ine $ExpectedServerSha256){throw 'Pinned package hash mismatch'}
    $serverManifest=Get-KvpServerManifest $server $ExpectedSignerCertificateSha256
    if($client.productName -cne 'Kermaria VPN' -or $client.product_version -cne $Version -or $serverManifest.version -cne $Version -or $client.source_commit -cne $ExpectedSourceCommit -or $serverManifest.sourceCommit -cne $ExpectedSourceCommit -or $client.product_source_clean -ne $true -or $client.build_branch -cne 'main' -or $client.unrelated_wip_preserved -ne $true -or $client.tracked_source_dirty -ne $false -or $client.CandidateShippingState -cne 'NO_GO' -or $client.scope -cne 'PROD_CANDIDATE' -or $client.lab_only -ne $false -or $client.installationAuthorization -cne 'LOCAL_ADMIN_ONLY' -or $client.installationMode -cne 'EMPTY' -or $client.servicesStartedAutomatically -ne $false -or $serverManifest.scope -cne 'PRODUCTION_TARGET_CANDIDATE' -or $serverManifest.deployment -cne 'NO_GO'){throw 'Matched clean-source package pair required'}
    $identity=Read-KvpJson ([IO.File]::ReadAllBytes((Get-KvpChild $source 'shared/packaging/product-identity.json')))
    if($identity.version -cne $Version -or $client.installRoot -cne $identity.editions.client.installRoot -or $client.newDataRoot -cne $identity.editions.client.newDataRoot -or $serverManifest.installRoot -cne $identity.editions.server.installRoot -or $serverManifest.newDataRoot -cne $identity.editions.server.newDataRoot){throw 'Commercial installation paths differ from product identity'}
    Assert-KvpMsi $msi $Version $ExpectedSignerCertificateSha256
    Assert-KvpFingerprints $source $client.source_files;Assert-KvpFingerprints $source $serverManifest.sourceFingerprints
    $payload=Get-KvpChild $clientRoot 'payload'
    $payloadNames=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach($file in $client.files){if(-not $payloadNames.Add($file.path) -or (Get-KvpSha (Get-KvpChild $payload $file.path)) -ine $file.sha256){throw 'Client build payload mismatch'}}
    if(@(Get-ChildItem $payload -Recurse -File -Force).Count -ne $payloadNames.Count){throw 'Unlisted client payload file'}
    $qualification=Read-KvpJson ([IO.File]::ReadAllBytes([IO.Path]::GetFullPath($QualificationRecord)))
    if($qualification.schema -cne 'kermaria-release-qualification-v1' -or $qualification.version -cne $Version -or $qualification.shippingState -cne 'PRODUCTION_NO_GO' -or $qualification.signatureScope -cne 'INTERNAL_PKI_QUALIFICATION'){throw 'Reviewed NO_GO qualification record required'}
    $evidence=@();foreach($entry in $qualification.evidence){$path=Get-KvpChild $source $entry.path;if((Get-KvpSha $path) -ine $entry.sha256){throw 'Qualification evidence digest mismatch'};$evidence+=@{path=$entry.path;sha256=$entry.sha256}}
    if($RequireProduction){throw 'PRODUCTION_NO_GO: signed package manifests and qualification gates do not authorize production publication'}
    $certificate=Get-Item -LiteralPath $CodeSigningCertificatePath
    if(-not $certificate.HasPrivateKey){throw 'Authorized non-exported signing key unavailable'}
    Assert-KvpCodeCertificate $certificate $ExpectedSignerCertificateSha256
    function ReleaseNote([string]$Name){
        $text=[IO.File]::ReadAllText((Join-Path $PSScriptRoot "templates/$Name")).Replace('{{VERSION}}',$Version).Replace('{{SOURCE_COMMIT}}',$ExpectedSourceCommit)
        if($Name -eq 'QUALIFICATION.md'){$text=$text.Replace('{{GATE_TABLE}}',(($qualification.gates|ForEach-Object{"| $($_.gate) | $($_.status) | $($_.detail) |"}) -join "`n"))}
        return $text.Replace("`r`n","`n")
    }
    # Validate all inputs before creating output; serialize publishers for this directory.
    $mutexName='Local\KermariaRelease-'+[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($final.ToUpperInvariant())))
    $mutex=[Threading.Mutex]::new($false,$mutexName);$ownedMutex=$mutex.WaitOne(0)
    if(-not $ownedMutex){throw 'Another publisher owns this release directory'}
    foreach($file in $editionFiles){
        if((Test-Path -LiteralPath $file.Destination) -and (Get-KvpSha $file.Destination) -ine $file.Sha256){throw "Existing edition file differs: $($file.Destination)"}
    }
    if(Test-Path -LiteralPath $final){
        $existing=& (Join-Path $PSScriptRoot 'Verify-Release.ps1') -Directory $final -ExpectedSignerCertificateSha256 $ExpectedSignerCertificateSha256 -SourceRoot $source
        $old=Read-KvpJson ([IO.File]::ReadAllBytes((Join-Path $final 'release-manifest.json')))
        $assetsMatch=$true
        foreach($name in 'ReleaseCommon.ps1','Verify-Release.ps1'){if((Get-KvpSha (Join-Path $PSScriptRoot $name)) -ine (Get-KvpSha (Join-Path $final $name))){$assetsMatch=$false}}
        foreach($name in 'INSTALLATION.md','QUALIFICATION.md'){if([IO.File]::ReadAllText((Join-Path $final $name)) -cne (ReleaseNote $name)){$assetsMatch=$false}}
        if(-not $assetsMatch -or $old.clientBuildManifestSha256 -ine $ExpectedClientManifestSha256 -or $old.sourceCommit -cne $ExpectedSourceCommit -or (Get-KvpSha (Join-Path $final "Kermaria-VPN-Client-$Version-x64.msi")) -ine $ExpectedClientSha256 -or (Get-KvpSha (Join-Path $final "Kermaria-VPN-Server-$Version-x64.zip")) -ine $ExpectedServerSha256 -or $old.qualificationRecordSha256 -ine (Get-KvpSha $QualificationRecord) -or $old.publisherSha256 -ine (Get-KvpSha $PSCommandPath)){throw 'Existing release differs; preserve it and use a separately reviewed release version'}
        Publish-EditionFiles $final
        $existing;return
    }
    New-Item -ItemType Directory -Path $archiveRoot -Force|Out-Null
    $stage=Get-KvpChild $archiveRoot ('.staging-'+$Version+'-'+[Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $stage|Out-Null
    # On any failure, retain staging for inspection; never delete historical or new data.
    Copy-Item -LiteralPath $msi -Destination (Join-Path $stage $clientName)
    Copy-Item -LiteralPath $server -Destination (Join-Path $stage $serverName)
    foreach($name in 'ReleaseCommon.ps1','Verify-Release.ps1'){Copy-Item -LiteralPath (Join-Path $PSScriptRoot $name) -Destination (Join-Path $stage $name)}
    foreach($name in 'INSTALLATION.md','QUALIFICATION.md'){
        Write-KvpUtf8 (Join-Path $stage $name) (ReleaseNote $name)
    }
    Write-KvpUtf8 (Join-Path $stage 'SHA256SUMS.txt') ($ExpectedClientSha256.ToUpperInvariant()+"  $clientName`n"+$ExpectedServerSha256.ToUpperInvariant()+"  $serverName`n")
    $files=@(Get-ChildItem -LiteralPath $stage -File|Sort-Object Name|ForEach-Object{[ordered]@{path=$_.Name;bytes=$_.Length;sha256=Get-KvpSha $_.FullName}})
    $manifest=[ordered]@{schema='kermaria-canonical-release-v1';productName='Kermaria VPN';version=$Version;sourceCommit=$ExpectedSourceCommit;shippingState='PRODUCTION_NO_GO';softwareInstallationState='EMPTY_INSTALLABLE';vpnActivationAuthorization='SEPARATE_REQUIRED';domainJoinRequired=$false;buildBranch='main';commercialNamesDoNotChangeQualification=$true;signatureScope=$qualification.signatureScope;signerCertificateSha256=$ExpectedSignerCertificateSha256.ToUpperInvariant();publisherSha256=Get-KvpSha $PSCommandPath;clientBuildManifestSha256=$ExpectedClientManifestSha256.ToUpperInvariant();qualificationRecordSha256=Get-KvpSha $QualificationRecord;qualification=$qualification.gates;qualificationEvidence=$evidence;sourceFingerprints=@{client=$client.source_files;server=$serverManifest.sourceFingerprints};installation=@{clientRoot=$client.installRoot;clientNewDataRoot=$client.newDataRoot;serverRoot=$serverManifest.installRoot;serverNewDataRoot=$serverManifest.newDataRoot;existingDataRoots=$client.existingDataRoots;businessConfiguration='EMPTY';dataAdmission='DENY';productionReceiptIncluded=$false};originalPackageState=@{client=$client.CandidateShippingState;server=$serverManifest.deployment;packagesModified=$false};files=$files}
    $manifestPath=Join-Path $stage 'release-manifest.json';Write-KvpUtf8 $manifestPath ($manifest|ConvertTo-Json -Depth 12)
    $cms=[Security.Cryptography.Pkcs.SignedCms]::new([Security.Cryptography.Pkcs.ContentInfo]::new([IO.File]::ReadAllBytes($manifestPath)),$true)
    $private=[Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($certificate)
    if($null -eq $private){throw 'Existing RSA signing provider required'}
    try{$signer=[Security.Cryptography.Pkcs.CmsSigner]::new($certificate);$signer.DigestAlgorithm=[Security.Cryptography.Oid]::new('2.16.840.1.101.3.4.2.1');$signer.PrivateKey=$private;$signer.SignaturePadding=[Security.Cryptography.RSASignaturePadding]::Pkcs1;$cms.ComputeSignature($signer)}finally{$private.Dispose()}
    [IO.File]::WriteAllBytes((Join-Path $stage 'release-manifest.p7s'),$cms.Encode())
    $checked=& (Join-Path $PSScriptRoot 'Verify-Release.ps1') -Directory $stage -ExpectedSignerCertificateSha256 $ExpectedSignerCertificateSha256 -SourceRoot $source
    [void](Assert-KvpLocalPath $stage);[void](Assert-KvpLocalPath $final)
    if(Test-Path -LiteralPath $final){throw 'Release appeared concurrently; staging preserved'}
    [IO.Directory]::Move($stage,$final)
    Publish-EditionFiles $final
    [pscustomobject]@{directory=$final;shippingState=$checked.shippingState;sourceCommit=$checked.sourceCommit;files=$checked.verifiedFiles;historicalBuildsDeleted=0;historicalBuildsMoved=0}
} finally {foreach($lock in $locks){$lock.Dispose()};if($ownedMutex){$mutex.ReleaseMutex()};if($null -ne $mutex){$mutex.Dispose()}}
