param(
    [Parameter(Mandatory)][string]$BundleDirectory,
    [Parameter(Mandatory)][string]$ProvisioningDirectory,
    [Parameter(Mandatory)][guid]$ExpectedMachineUuid,
    [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{40}$')][string]$TrustedCodeSignerThumbprint,
    [switch]$ReuseExistingData,
    [switch]$ReusePreparedPki
)
$common=Join-Path $PSScriptRoot 'Common.ps1'
$commonSignature=Get-AuthenticodeSignature -LiteralPath $common
if($commonSignature.Status -ne 'Valid' -or $commonSignature.SignerCertificate.Thumbprint -ne $TrustedCodeSignerThumbprint){throw 'Bibliothèque de configuration non approuvée.'}
. $common
$machine=Assert-CandidateMachine $ExpectedMachineUuid
$manifest=Assert-CandidateBundle $BundleDirectory $TrustedCodeSignerThumbprint
Assert-CandidatePrivate $ProvisioningDirectory
$deployment=Read-CandidateJson (Join-Path $ProvisioningDirectory 'deployment.json')
if($deployment.schema -ne 'kermaria-candidate-deployment-v1' -or $deployment.scope -ne 'PREPRODUCTION_CANDIDATE' -or [guid]$deployment.machineUuid -ne $ExpectedMachineUuid -or $deployment.role -ne 'server'){throw 'Provisionnement non lié à cette machine candidate.'}
$apiConfig=Read-CandidateJson (Join-Path $ProvisioningDirectory 'api-service.json')
$updates=Read-CandidateJson (Join-Path $ProvisioningDirectory 'update-config.json')
$crl=Read-CandidateJson (Join-Path $ProvisioningDirectory 'crl-service.json')
if($apiConfig.mode -ne 'PREPRODUCTION_CANDIDATE' -or $updates.mode -ne 'PREPRODUCTION_CANDIDATE' -or $apiConfig.organization -ne $deployment.organization -or $updates.organization -ne $deployment.organization -or -not $updates.enableRenewal){throw 'Configuration de préproduction incohérente.'}
$apiName='KermariaVpnControlApiCandidate'
$crlName='KermariaVpnCrlCandidate'
$apiProgram=Join-Path $env:ProgramFiles 'KermariaVPN\ControlApiCandidate'
$pkiProgram=Join-Path $env:ProgramFiles 'KermariaVPN\PkiCandidate'
$crlProgram=Join-Path $env:ProgramFiles 'KermariaVPN\CrlCandidate'
Assert-CandidatePath $apiProgram;Assert-CandidatePath $apiConfig.updateRoot
if((Get-Service $apiName -ErrorAction SilentlyContinue) -or (Test-Path -LiteralPath $apiProgram)){throw 'Instance candidate déjà présente ; migration explicite requise.'}
if($ReusePreparedPki){
    Assert-CandidatePrivate $pkiProgram;Assert-CandidatePrivate $crlProgram
    Assert-CandidateModule $pkiProgram (Join-Path $BundleDirectory 'pki');Assert-CandidateModule $crlProgram (Join-Path $BundleDirectory 'crl')
}elseif((Get-Service $crlName -ErrorAction SilentlyContinue) -or (Test-Path -LiteralPath $pkiProgram) -or (Test-Path -LiteralPath $crlProgram)){throw 'PKI préparée présente ; réutilisation explicite requise.'}
if($apiConfig.port -eq $apiConfig.machine.port -or (Get-NetTCPConnection -State Listen -LocalPort $apiConfig.port,$apiConfig.machine.port -ErrorAction SilentlyContinue)){throw 'Point administratif ou machine déjà occupé.'}
$root=[IO.Path]::GetDirectoryName($apiConfig.updateRoot)
if(Test-Path -LiteralPath (Join-Path $apiConfig.updateRoot 'store\update-store.v1.json')) {
    if(-not $ReuseExistingData){throw 'Données candidates présentes ; réutilisation explicite requise.'}
    $owner=Read-CandidateJson (Join-Path $root 'owner.json')
    if($owner.schema -ne 'kermaria-candidate-owner-v1' -or [guid]$owner.machineUuid -ne $ExpectedMachineUuid -or $owner.organization -ne $deployment.organization -or $owner.scope -ne 'PREPRODUCTION_CANDIDATE'){throw 'Propriété des données non confirmée.'}
} elseif($ReuseExistingData){throw 'État candidat à réutiliser absent.'}
New-CandidatePrivate $root
$audit=Join-Path $root 'setup-audit.jsonl'
Write-CandidateAudit $audit 'server.install' 'begin'
try {
    if(-not $crl.renewEnabled -or $crl.issuerSha256 -notmatch '^[A-Fa-f0-9]{64}$'){throw 'Publication CRL durable non configurée.'}
    $crlUri=[uri]$crl.listenUrl
    if($crlUri.Scheme -ne 'http' -or $crlUri.UserInfo -or $crlUri.AbsolutePath -ne '/' -or $crlUri.Port -in @($apiConfig.port,$apiConfig.machine.port)){throw 'Écoute CRL incohérente.'}
    foreach($path in @($crl.path,$crl.issuerCertificatePath,$crl.checkpointPath,$crl.renewStatePath)){Assert-CandidatePath $path}
    if(-not $ReusePreparedPki){
        New-CandidatePrivate $pkiProgram;New-CandidatePrivate $crlProgram
        Get-ChildItem -LiteralPath (Join-Path $BundleDirectory 'pki') -Force|Copy-Item -Destination $pkiProgram -Recurse
        Get-ChildItem -LiteralPath (Join-Path $BundleDirectory 'crl') -Force|Copy-Item -Destination $crlProgram -Recurse
    }
    $crlArguments=@('--urls',$crl.listenUrl,'--Crl:ServiceName',$crlName,'--Crl:Path',$crl.path,'--Crl:IssuerCertificatePath',$crl.issuerCertificatePath,'--Crl:IssuerSha256',$crl.issuerSha256,'--Crl:CheckpointPath',$crl.checkpointPath,'--Crl:Route',$crl.route,'--Crl:RenewEnabled','true','--Crl:RenewExecutable',(Join-Path $pkiProgram 'Kermaria.Pki.exe'),'--Crl:RenewStatePath',$crl.renewStatePath,'--Crl:RenewWarningHours',[string]$crl.renewWarningHours)
    if($crl.pollSeconds){$crlArguments+=@('--Crl:PollSeconds',[string]$crl.pollSeconds)}
    if(@($crlArguments|Where-Object {$_ -match '"|[\r\n]'}).Count){throw 'Argument CRL invalide.'}
    $crlImage='"'+(Join-Path $crlProgram 'CrlService.exe')+'" '+(($crlArguments|ForEach-Object {'"'+$_+'"'}) -join ' ')
    if($ReusePreparedPki){$existing=Get-CimInstance Win32_Service -Filter "Name='$crlName'";if(-not $existing -or $existing.StartName -ne 'LocalSystem' -or $existing.PathName -cne $crlImage){throw 'Service CRL préparé différent.'}}
    else{New-Service -Name $crlName -DisplayName 'Kermaria VPN publication CRL candidate' -BinaryPathName $crlImage -StartupType Automatic|Out-Null}
    $apiData=Join-Path $root 'ControlApi';New-CandidatePrivate $apiData;New-CandidatePrivate (Join-Path $apiData 'audit')
    New-CandidatePrivate $apiConfig.updateRoot;New-CandidatePrivate (Join-Path $apiConfig.updateRoot 'store')
    if($ReuseExistingData) {
        foreach($pair in @(@('api-service.json',(Join-Path $apiData 'service.json')),@('update-config.json',(Join-Path $apiConfig.updateRoot 'update-config.json')))) {
            if((Get-FileHash -LiteralPath (Join-Path $ProvisioningDirectory $pair[0])).Hash -ne (Get-FileHash -LiteralPath $pair[1]).Hash){throw 'Configuration différente ; migration explicite requise.'}
        }
    } else {
        Copy-Item -LiteralPath (Join-Path $ProvisioningDirectory 'api-service.json') -Destination (Join-Path $apiData 'service.json')
        Copy-Item -LiteralPath (Join-Path $ProvisioningDirectory 'update-config.json') -Destination (Join-Path $apiConfig.updateRoot 'update-config.json')
        New-Item -ItemType File -Path (Join-Path $apiData 'audit\api-audit.jsonl') -ErrorAction Stop|Out-Null
    }
    New-CandidatePrivate $apiProgram
    Get-ChildItem -LiteralPath (Join-Path $BundleDirectory 'api') -Force|Copy-Item -Destination $apiProgram -Recurse
    $apiExe=Join-Path $apiProgram 'Kermaria.ControlApi.exe'
    if(-not $ReuseExistingData){& $apiExe --initialize-update-store-candidate --config (Join-Path $apiData 'service.json');if($LASTEXITCODE -ne 0){throw 'Initialisation candidate du magasin échouée.'}}
    $image='"'+$apiExe+'" --service-candidate --config "'+(Join-Path $apiData 'service.json')+'"'
    New-Service -Name $apiName -DisplayName 'Kermaria VPN administration et distribution candidate' -BinaryPathName $image -StartupType Automatic -DependsOn $crlName|Out-Null
    $quic=Join-Path $BundleDirectory 'quic\Install.ps1'
    $quicLog=Join-Path $root ('quic-install-'+[guid]::NewGuid().ToString('N')+'.jsonl')
    if($ReuseExistingData){& $quic -ReuseExistingData -TrustedPolicyKeySha256 $deployment.policyPublicKeySha256 -TrustedCodeSignerThumbprint $TrustedCodeSignerThumbprint -LogPath $quicLog}
    else{& $quic -ProvisioningDirectory (Join-Path $ProvisioningDirectory 'quic') -TrustedPolicyKeySha256 $deployment.policyPublicKeySha256 -TrustedCodeSignerThumbprint $TrustedCodeSignerThumbprint -LogPath $quicLog}
    & sc.exe failure KermariaVpnQuicL3Active reset= 86400 actions= restart/10000/restart/30000/restart/60000|Out-Null
    if($LASTEXITCODE -ne 0){throw 'Reprise SCM du relais non configurée.'}
    [ordered]@{schema='kermaria-candidate-owner-v1';scope='PREPRODUCTION_CANDIDATE';machineUuid=$machine;organization=$deployment.organization;apiProgram=$apiProgram;apiImage=$image;apiService=$apiName;crlProgram=$crlProgram;crlImage=$crlImage;crlService=$crlName;pkiProgram=$pkiProgram;bundleSource=$manifest.sourceCommit}|ConvertTo-Json|Set-Content -LiteralPath (Join-Path $root 'owner.json') -Encoding UTF8
    Write-CandidateAudit $audit 'server.install' 'installed_not_started'
    Write-Output 'Services candidats créés en automatique ; premier démarrage explicite après contrôle de la CRL et des identités.'
} catch {
    Write-CandidateAudit $audit 'server.install' 'failed_state_preserved'
    throw
}
