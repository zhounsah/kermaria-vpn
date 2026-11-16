#requires -Version 7.2
[CmdletBinding()]
param([Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$ExpectedScriptSha256,
      [ValidatePattern('^C:\\LAB_ONLY\\[A-Za-z0-9_\\-]+$')][string]$InputDirectory='C:\LAB_ONLY\empty-server-20261116\input',
      [ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$ExpectedBundleSha256='5354BE0F4DEE826EAAAC89D5A182A53BAAA0E350EA5E34013CD3803A0251B494',
      [ValidatePattern('^[a-f0-9]{40}$')][string]$ExpectedSourceCommit='362bcdec21b5dd71bb0a6def889eb80a8a6ee8d2',
      [ValidatePattern('^C:\\LAB_ONLY\\server-lifecycle-20261116-[A-Za-z0-9-]+$')][string]$CampaignRoot='C:\LAB_ONLY\server-lifecycle-20261116-0434d')
$ErrorActionPreference='Stop'
$env:PSModulePath=Join-Path $PSHOME 'Modules'
if((Get-FileHash -LiteralPath $PSCommandPath).Hash -ine $ExpectedScriptSha256){throw 'Lifecycle test script hash mismatch'}
if(-not $IsWindows -or [Environment]::MachineName -ine 'KVP-MCTRL-LAB' -or
   (Get-CimInstance Win32_ComputerSystemProduct).UUID -ine '28a326a2-2bb1-4480-899e-71825c2b9405' -or
   (Get-CimInstance Win32_ComputerSystem).PartOfDomain -or
   (Get-CimInstance Win32_OperatingSystem).BuildNumber -ne '26100'){throw 'Exact isolated Server 2025 target required'}
if(-not ([Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Elevated operator required'}
$root=[IO.Path]::GetFullPath($CampaignRoot)
$data=Join-Path $root 'data';$releaseA=Join-Path $root 'release-a';$releaseB=Join-Path $root 'release-b'
$inputRoot=$InputDirectory
$bundle=Join-Path $inputRoot 'server.zip';$installer=Join-Path $inputRoot 'install\Install-EmptyServer.ps1'
$url='http://127.0.0.1:18081';$serviceName='KermariaVpnServerManagement'
$bundleHash=$ExpectedBundleSha256
$source=$ExpectedSourceCommit
$signer='C1F8B690188BE9E0AE5583E7168B4A30BA73CE5AB4873A2E754DEA60FF992CD4'
function Emit($event,$value){[pscustomobject]@{event=$event;utc=[DateTime]::UtcNow.ToString('o');value=$value}|ConvertTo-Json -Depth 10 -Compress|Write-Output}
function CommandFor($release){'"'+(Join-Path $release 'api\Kermaria.ControlApi.exe')+'" --windows-service true --data-dir "'+$data+'" --management-url "'+$url+'"'}
function OwnedService {
    $svc=Get-CimInstance Win32_Service -Filter "Name='$serviceName'"
    if($svc -and ($svc.PathName -cnotin @((CommandFor $releaseA),(CommandFor $releaseB)) -or $svc.StartName -ne 'LocalSystem' -or $svc.StartMode -ne 'Manual')){throw 'Unowned service; preserve and stop'}
    return $svc
}
function RemoveOwnedService {
    $svc=OwnedService
    if(-not $svc){return}
    if($svc.State -ne 'Stopped'){Stop-Service $serviceName;(Get-Service $serviceName).WaitForStatus('Stopped',[TimeSpan]::FromSeconds(20))}
    if(@([Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners()|Where-Object Port -eq 18081).Count){throw 'Management listener not released'}
    $svc=OwnedService;$result=Invoke-CimMethod -InputObject $svc -MethodName Delete
    if($result.ReturnValue -ne 0){throw 'Owned SCM service removal failed'}
    $deadline=[DateTime]::UtcNow.AddSeconds(5)
    do{Start-Sleep -Milliseconds 100;$left=Get-CimInstance Win32_Service -Filter "Name='$serviceName'"}while($left -and [DateTime]::UtcNow -lt $deadline)
    if($left){throw 'Owned service remains registered'}
}
function StartOwnedService($release){
    $svc=OwnedService;if(-not $svc -or $svc.PathName -cne (CommandFor $release)){throw 'Wrong owned release registered'}
    Start-Service $serviceName
    $deadline=[DateTime]::UtcNow.AddSeconds(20)
    do{Start-Sleep -Milliseconds 200;$svc=OwnedService;$listeners=@([Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners()|Where-Object Port -eq 18081)}while(($svc.State -ne 'Running' -or -not $listeners.Count) -and [DateTime]::UtcNow -lt $deadline)
    if($svc.State -ne 'Running' -or $listeners.Count -ne 1 -or $listeners[0].Address.ToString() -ne '127.0.0.1'){throw 'Native service or loopback endpoint missing'}
    return $svc
}
function AssertEmpty($configuration,$revision){
    if($configuration.revision -ne $revision -or $null -eq $configuration.PSObject.Properties['dataConfigured'] -or
       $configuration.dataConfigured -isnot [bool] -or $configuration.dataConfigured -ne $false){throw 'Unexpected configuration state'}
    foreach($name in 'organizations','hubs','addressPools','routes','acl','transports','modules','pkiProviders','trustAnchors'){
        if($null -eq $configuration.$name -or @($configuration.$name).Count -ne 0){throw 'Business object unexpectedly configured'}
    }
}
function PrivateSnapshot {
    $snapshot=@{}
    foreach($name in 'administrator.token','administrator.json','configuration-history.json'){
        $path=Join-Path $data $name;$acl=Get-Acl -LiteralPath $path
        if(-not $acl.AreAccessRulesProtected){throw 'Private state ACL is not protected'}
        $owner=$acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
        if($owner -notin @('S-1-5-18','S-1-5-32-544')){throw 'Private state has incompatible machine owner'}
        foreach($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
            if($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin @('S-1-5-18','S-1-5-32-544')){throw 'Private state has an unexpected allow ACE'}
        }
        # These values stay in this process and are never emitted or persisted.
        $snapshot[$name]=@{hash=(Get-FileHash -LiteralPath $path).Hash;sddl=$acl.GetSecurityDescriptorSddlForm('All')}
    }
    return $snapshot
}
function SameSnapshot($before,$after){
    foreach($name in $before.Keys){if($before[$name].hash -cne $after[$name].hash -or $before[$name].sddl -cne $after[$name].sddl){return $false}}
    return $true
}
function WriteApproval($release,$suffix){
    $approval=Join-Path $root "approval-$suffix.json"
    $record=[ordered]@{schema='kermaria-empty-install-approval-v1';scope='EMPTY_INSTALL_ONLY';target='KVP-MCTRL-LAB';owner='HOME\zhounsah';authorizationReference='Owner supervision 2026-11-16 04:34 Paris: reversible lifecycle on already-authorized isolated bench';packageSha256=$bundleHash;releaseDirectory=$release;dataDirectory=$data;managementUrl=$url;dataAdmissionAuthorized=$false;expiresAtUtc=[DateTimeOffset]::UtcNow.AddHours(2).ToString('o')}
    [IO.File]::WriteAllText($approval,($record|ConvertTo-Json -Depth 4),[Text.UTF8Encoding]::new($false))
    return @{Operation='Install';Bundle=$bundle;ExpectedCommit=$source;ExpectedSignerCertificateSha256=$signer;OwnerApproval=$approval;OwnerApprovalSha256=(Get-FileHash $approval).Hash;ReleaseDirectory=$release;DataDirectory=$data;ManagementUrl=$url}
}
if((Get-FileHash -LiteralPath $bundle).Hash -ine $bundleHash){throw 'Held native bundle hash mismatch'}
Add-Type -AssemblyName System.Security.Cryptography.Pkcs
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip=[IO.Compression.ZipFile]::OpenRead($bundle)
$scriptLocks=[Collections.Generic.List[IO.FileStream]]::new()
try {
    function EntryBytes($name,[long]$limit){
        $matches=@($zip.Entries|Where-Object FullName -ceq $name)
        if($matches.Count -ne 1 -or $matches[0].Length -le 0 -or $matches[0].Length -gt $limit){throw 'Bounded immutable manifest entry required'}
        $stream=$matches[0].Open();try{$memory=[IO.MemoryStream]::new();try{$stream.CopyTo($memory);return ,$memory.ToArray()}finally{$memory.Dispose()}}finally{$stream.Dispose()}
    }
    $manifestBytes=EntryBytes 'manifest.json' 67108864
    $cms=[Security.Cryptography.Pkcs.SignedCms]::new([Security.Cryptography.Pkcs.ContentInfo]::new($manifestBytes),$true)
    $cms.Decode((EntryBytes 'manifest.p7s' 1048576));$cms.CheckSignature($false)
    if($cms.SignerInfos.Count -ne 1 -or $cms.SignerInfos[0].Certificate.GetCertHashString('SHA256') -ine $signer){throw 'Trusted manifest signer mismatch'}
    $manifest=[Text.Encoding]::UTF8.GetString($manifestBytes)|ConvertFrom-Json
    if($manifest.sourceCommit -cne $source){throw 'Trusted source manifest mismatch'}
    foreach($name in 'Install-EmptyServer.ps1','ManagementEndpoint.ps1','Verify-ProductionBundle.ps1','ArchiveIntegrity.ps1','WindowsScm.ps1'){
        $file=Join-Path $inputRoot "install\$name"
        $checked=$file
        while($checked){$item=Get-Item -LiteralPath $checked;if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'Installer dependency reparse refused'};$checked=[IO.Path]::GetDirectoryName($item.FullName)}
        $entry=@($manifest.files|Where-Object path -ceq "install/$name")
        if($entry.Count -ne 1){throw 'Signed installer dependency missing'}
        $lock=[IO.File]::Open($file,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
        $scriptLocks.Add($lock)
        if([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($lock)) -ine $entry[0].sha256){throw 'Installer dependency differs from signed manifest'}
    }
} catch {foreach($lock in $scriptLocks){$lock.Dispose()};throw}
finally {$zip.Dispose()}
try {
if(Test-Path $root){throw 'Fresh lifecycle root required'}
if(Get-Service $serviceName -ErrorAction SilentlyContinue){throw 'Preserve pre-existing service'}
if(@([Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners()|Where-Object Port -eq 18081).Count){throw 'Preserve pre-existing listener'}
New-Item -ItemType Directory -Path $root|Out-Null
& icacls.exe $root /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'|Out-Null
if($LASTEXITCODE -ne 0){throw 'Lifecycle root ACL failed'}
$token=$null;$baseline=$null
try {
    $a=WriteApproval $releaseA 'a';$b=WriteApproval $releaseB 'b'
    & $installer @a|Out-Null
    $svc=OwnedService
    if($svc.State -ne 'Stopped' -or (Test-Path $data)){throw 'Initial install started or provisioned data unexpectedly'}
    Emit 'install-a' @{status=$svc.State;mode=$svc.StartMode;dataProvisioned=$false}
    $exe=Join-Path $releaseA 'api\Kermaria.ControlApi.exe'
    & $exe --initialize-commercial-admin --data-dir $data --administrator-id 'persistence-admin'|Out-Null
    if($LASTEXITCODE -ne 0){throw 'Explicit admin initialization failed'}
    $svc=StartOwnedService $releaseA
    $token=[IO.File]::ReadAllText((Join-Path $data 'administrator.token'))
    $headers=@{Authorization="Bearer $token"}
    $before=Invoke-RestMethod "$url/api/v1/configuration" -Headers $headers;AssertEmpty $before 0
    $body='{"schemaVersion":1,"revision":0,"organizations":[],"hubs":[],"addressPools":[],"routes":[],"acl":[],"transports":[],"modules":[],"pkiProviders":[],"trustAnchors":[]}'
    $putHeaders=@{Authorization="Bearer $token";'If-Match'='0';'X-Change-Reason'='persistence-test'}
    $persisted=Invoke-RestMethod "$url/api/v1/configuration" -Method Put -Headers $putHeaders -SkipHeaderValidation -ContentType 'application/json' -Body $body;AssertEmpty $persisted 1
    $history=Get-Content (Join-Path $data 'configuration-history.json') -Raw|ConvertFrom-Json
    if($history.entries.Count -ne 1 -or $history.entries[0].actor -ne 'persistence-admin' -or $history.entries[0].reason -ne 'persistence-test'){throw 'Audit identity or history discontinuity'}
    $baseline=PrivateSnapshot
    Emit 'admin-to-system-persisted' @{revision=$persisted.revision;historyEntries=$history.entries.Count;actor=$history.entries[0].actor;credentialProtected=$true;businessObjects=0;serviceAccount=$svc.StartName}
    $pidBefore=$svc.ProcessId;$directRefused=$false
    if($svc.State -cne 'Running'){throw 'Service must be Running before direct refusal test'}
    try{& $installer @b|Out-Null}catch{if($_.Exception.Message -like 'Existing service must be handled*'){$directRefused=$true}else{throw}}
    $unchanged=OwnedService
    if(-not $directRefused -or $unchanged.State -cne 'Running' -or $unchanged.ProcessId -ne $pidBefore -or $unchanged.PathName -cne (CommandFor $releaseA) -or (Test-Path $releaseB) -or -not (SameSnapshot $baseline (PrivateSnapshot))){throw 'Direct installer refusal did not preserve active state'}
    Emit 'direct-signed-installer-refusal' @{refused=$true;stateRunningUnchanged=$true;pidUnchanged=$true;privateStateUnchanged=$true;releaseBNotCreated=$true}
    RemoveOwnedService
    if(-not (SameSnapshot $baseline (PrivateSnapshot))){throw 'Private state changed during stop/detach'}
    & $installer @b|Out-Null
    if(-not (SameSnapshot $baseline (PrivateSnapshot))){throw 'Reinstall altered pre-existing private state'}
    $svc=StartOwnedService $releaseB
    $restored=Invoke-RestMethod "$url/api/v1/configuration" -Headers $headers;AssertEmpty $restored 1
    if(-not (SameSnapshot $baseline (PrivateSnapshot))){throw 'Restart altered credential, history or ACL'}
    $wrong=Invoke-WebRequest "$url/api/v1/configuration" -Headers @{Authorization='Bearer invalid-qualification-token'} -SkipHttpErrorCheck
    $stale=Invoke-WebRequest "$url/api/v1/configuration" -Method Put -Headers $putHeaders -SkipHeaderValidation -ContentType 'application/json' -Body $body -SkipHttpErrorCheck
    if($wrong.StatusCode -ne 401 -or $stale.StatusCode -ne 409 -or -not (SameSnapshot $baseline (PrivateSnapshot))){throw 'Authorization/CAS preservation failed'}
    $product=Invoke-RestMethod "$url/api/v1/product"
    if($product.dataAdmission -ne 'denied_until_independently_authorized_policy' -or $product.networkObjectsCreatedAutomatically){throw 'Empty product default deny failed'}
    Emit 'same-version-reinstallation-preserved' @{version='1.0.0';revision=$restored.revision;sameCredentialAuthenticated=$true;credentialIdentityHistoryAclUnchanged=$true;businessObjects=0;wrongCredential=$wrong.StatusCode;staleCas=$stale.StatusCode;dataAdmission=$product.dataAdmission;upgradeClaim=$false;automaticRepairClaim=$false}
} catch {
    Emit 'failed' @{type=$_.Exception.GetType().Name;message=$_.Exception.Message}
    throw
} finally {
    $token=$null
    RemoveOwnedService
    $same=if($baseline){SameSnapshot $baseline (PrivateSnapshot)}else{$null}
    Emit 'rollback-owned-service-only' @{serviceAbsent=!(Get-Service $serviceName -ErrorAction SilentlyContinue);releaseAPreserved=Test-Path $releaseA;releaseBPreserved=Test-Path $releaseB;dataPreserved=Test-Path $data;privateStateUnchanged=$same;checkpointRestored=$false;dataDeleted=$false}
}
} finally {foreach($lock in $scriptLocks){$lock.Dispose()}}
