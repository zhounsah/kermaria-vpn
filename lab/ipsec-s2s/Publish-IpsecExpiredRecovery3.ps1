[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
if($env:COMPUTERNAME -cne 'KERMARIA-SRV-01'){throw 'WRONG_HYPERV_HOST'}
$root='F:\KermariaVPN\VM\IPSEC-S2S-20261202';$out=Join-Path $root 'windows-recover-expired-publication-3.json'
if(Test-Path -LiteralPath $out){throw 'RECEIPT_EXISTS'}
$oldDraft=Get-Content -Raw -LiteralPath (Join-Path $root 'windows-draft-fixture.json')|ConvertFrom-Json
if($oldDraft.organization -cne 'ipsec-lab' -or $oldDraft.tunnelId -cne 'ipsec-lab-tunnel' -or $oldDraft.configurationSha256 -cne '282846d66b3fcacd3c54d4f3c520f19297e814b80c7a967787e328a62cd606fb'){throw 'DRAFT_SCOPE_MISMATCH'}
$vm=Get-VM -Id '85e509cf-fc64-42de-92bd-f7aa3da20516'
if($vm.Name -cne 'KVP-IPSEC-S2S-WINDOWS' -or $vm.State -ne 'Running'){throw 'VM_SCOPE_MISMATCH'}
$a=@(Get-VMNetworkAdapter -VM $vm)
if($a.Count -ne 2 -or @($a|Where-Object {$_.SwitchName -notin @('KVP-IPSEC-S2S-WAN','KVP-IPSEC-S2S-LAN-A') -or (Get-VMSwitch -Id $_.SwitchId).SwitchType -ne 'Private'}).Count){throw 'NETWORK_SCOPE_MISMATCH'}
$vault=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KermariaQualification-IPsec-S2S'
$guest=Import-Clixml -LiteralPath (Join-Path $vault 'Server.cred.xml');$admin=Import-Clixml -LiteralPath (Join-Path $vault 'ProductAdminObserved.cred.xml')
$result=Invoke-Command -VMId $vm.Id -Credential $guest -ArgumentList $admin,$oldDraft.configurationSha256 -ScriptBlock {
    param($credential,$oldHash)
    $ErrorActionPreference='Stop'
    if($env:COMPUTERNAME -cne 'KVP-S2S-WIN' -or (Get-CimInstance Win32_ComputerSystem).PartOfDomain -or -not (Confirm-SecureBootUEFI) -or @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count){throw 'GUEST_SCOPE_MISMATCH'}
    $origin='http://127.0.0.1:19149';$headers=@{Origin=$origin;'X-Change-Reason'='Reprise temporelle de la politique expiree de fixture IPsec'}
    $body=@{username=$credential.UserName;password=$credential.GetNetworkCredential().Password}|ConvertTo-Json -Compress
    try {$login=Invoke-RestMethod -Uri "$origin/api/v1/admin/login" -Method Post -Headers $headers -ContentType 'application/json' -Body $body -SessionVariable labSession -TimeoutSec 10} finally {$body=$null}
    if(-not $login.authenticated){throw 'ADMIN_LOGIN_FAILED'}
    function Invoke-Lab([string]$method,[string]$path,$data=$null){
        $options=@{Uri="$origin$path";Method=$method;Headers=$headers;WebSession=$labSession;TimeoutSec=90;ErrorAction='Stop'}
        if($null -ne $data){$options.ContentType='application/json';$options.Body=$data|ConvertTo-Json -Depth 40 -Compress}
        try {Invoke-RestMethod @options}
        catch {
            $status=0;$code='unavailable';if($null -ne $_.Exception.Response){$status=[int]$_.Exception.Response.StatusCode}
            if($_.ErrorDetails.Message){try {$parsed=$_.ErrorDetails.Message|ConvertFrom-Json;if($parsed.error -match '^[a-z0-9_-]{1,120}$'){$code=$parsed.error}elseif($parsed.reason -match '^[a-z0-9_-]{1,120}$'){$code=$parsed.reason}} catch {}}
            throw "RECOVERY_STEP_${path}_HTTP_${status}_$code"
        }
    }
    try {
        $state=Invoke-Lab 'Get' '/api/v1/policy-authoring/state';$authorities=@($state.authorities|Where-Object organizationId -ceq 'ipsec-lab')
        if($authorities.Count -ne 1){throw 'AUTHORITY_SCOPE_MISMATCH'}
        $current=$authorities[0];$last=$current.latestPublication;$trust=$current.independentTrust
        if($current.trustState -cne 'registered' -or $last.revision -ne 2 -or $last.policySha256 -cne 'e0ea73e7ea7fe1f59e4ed9e1a2d4684af01f27575f44706bdf8f8a5218c78898' -or $trust.checkpoint.revision -ne 2 -or -not $last.policyAvailable -or -not $trust.pinsVerified -or -not $trust.chainVerified -or -not $trust.expired -or $last.policy.organizationId -cne 'ipsec-lab'){throw 'EXPIRED_POLICY_SCOPE_MISMATCH'}
        $grants=@($last.policy.ipsecTunnels)
        if($grants.Count -ne 1 -or $grants[0].tunnelId -cne 'ipsec-lab-tunnel' -or $grants[0].configurationSha256 -cne $oldHash){throw 'EXPIRED_POLICY_GRANTS_CHANGED'}
        $recovery=Invoke-Lab 'Get' '/api/v1/engine-setup/policy/recovery'
        if($recovery.manualReviewRequired -or $null -ne $recovery.indexedPolicyChange){throw 'POLICY_RECOVERY_REQUIRED'}
        $context=Invoke-Lab 'Post' '/api/v1/policy-authoring/context' @{}
        $now=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
        if($last.expiresAt -gt $now -or $context.maximumApprovalSeconds -lt 900 -or $context.maximumPolicySeconds -lt 86400){throw 'RECOVERY_TIME_SCOPE_MISMATCH'}
        $policy=$last.policy;$policy.revision=3;$policy.issuedAt=$now;$policy.expiresAt=$now+86400
        $review=Invoke-Lab 'Post' '/api/v1/policy-authoring/revocation-review/hash' @{scope='reprise temporelle fixture IPsec';excludedAuthoritySha256=@($trust.excludedAuthoritySha256);requiredRevokedSubjects=@($trust.requiredRevokedSubjects)}
        if($review.reviewSha256 -notmatch '^[a-f0-9]{64}$' -or $review.completenessVerified -ne $false){throw 'REVOCATION_REVIEW_MISMATCH'}
        $hash=Invoke-Lab 'Post' '/api/v1/policy-authoring/hash' $policy
        if($hash.policySha256 -notmatch '^[a-f0-9]{64}$'){throw 'POLICY_HASH_INVALID'}
        $approval=@{version=3;approvedAt=$now;expiresAt=$now+1800;policyExpiresAt=$now+86400;mode='PRODUCTION_NEW_INSTALLATION';operation='RECOVER_EXPIRED';authorityId=$current.authorityId;organizationId='ipsec-lab';owner=$context.owner;custodian=$context.custodianSid;policySha256=$hash.policySha256;profileSha256=$last.profileSha256;publicKeySha256=$current.publicKeySha256;baseCheckpoint=$trust.checkpoint;revocationReviewSha256=$review.reviewSha256;excludedAuthoritySha256=@($trust.excludedAuthoritySha256);requiredRevokedSubjects=@($trust.requiredRevokedSubjects)}
        $request=@{operation='publish';issuer=$null;publication=@{policy=$policy;approval=$approval;issuerPath=$current.issuerPath;publicKeyPath=$current.publicKeyPath;previousHistory=$last.historyPath;trustAnchor=$trust.trustPath;trustAnchorSha256=$trust.trustSha256}}
        $prepared=Invoke-Lab 'Post' '/api/v1/policy-authoring/prepare' $request
        if($prepared.confirmationSha256 -notmatch '^[a-f0-9]{64}$' -or $prepared.policySha256 -cne $hash.policySha256){throw 'RECOVERY_REVIEW_MISMATCH'}
        $confirmed=Invoke-Lab 'Post' '/api/v1/policy-authoring/confirm' @{request=$request;confirmationSha256=$prepared.confirmationSha256}
        if($confirmed.policySha256 -cne $hash.policySha256 -or -not $confirmed.historyPath){throw 'RECOVERY_PUBLICATION_UNCONFIRMED'}
        [pscustomobject]@{organization='ipsec-lab';operation='RECOVER_EXPIRED';previousRevision=2;revision=3;policySha256=$confirmed.policySha256;previousGrantedTunnel='ipsec-lab-tunnel';previousGrantedHash=$oldHash;customPortDraftAuthorized=$false;checkpointPlaced=$false;engineApplied=$false;expiresAt=$policy.expiresAt;utc=[datetime]::UtcNow.ToString('o')}
    } finally {try {Invoke-Lab 'Post' '/api/v1/admin/logout' @{}|Out-Null} catch {}}
}
$result|ConvertTo-Json -Depth 4|Set-Content -LiteralPath $out -Encoding UTF8
