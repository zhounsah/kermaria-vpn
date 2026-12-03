[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
if ($env:COMPUTERNAME -cne 'KERMARIA-SRV-01') { throw 'WRONG_HYPERV_HOST' }
$root='F:\KermariaVPN\VM\IPSEC-S2S-20261202'
$vm=Get-VM -Id '85e509cf-fc64-42de-92bd-f7aa3da20516'
if ($vm.Name -cne 'KVP-IPSEC-S2S-WINDOWS' -or $vm.State -ne 'Running') { throw 'VM_SCOPE_MISMATCH' }
$publication=Get-Content -LiteralPath (Join-Path $root 'windows-ipsec-grant-publication.json') -Raw | ConvertFrom-Json
if ($publication.organization -cne 'ipsec-lab' -or $publication.revision -ne 2 -or $publication.policySha256 -notmatch '^[a-f0-9]{64}$') { throw 'PUBLICATION_SCOPE_MISMATCH' }
$vault=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KermariaQualification-IPsec-S2S'
$guest=Import-Clixml -LiteralPath (Join-Path $vault 'Server.cred.xml');$admin=Import-Clixml -LiteralPath (Join-Path $vault 'ProductAdminObserved.cred.xml')
$result=Invoke-Command -VMId $vm.Id -Credential $guest -ArgumentList $admin,$publication.policySha256 -ScriptBlock {
    param($credential,$policyHash)
    $ErrorActionPreference='Stop'
    if ($env:COMPUTERNAME -cne 'KVP-S2S-WIN' -or (Get-CimInstance Win32_ComputerSystem).PartOfDomain -or @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count) { throw 'GUEST_SCOPE_MISMATCH' }
    $origin='http://127.0.0.1:19149';$reason='Application autorisation fixture IPsec isolee';$headers=@{Origin=$origin;'X-Change-Reason'=$reason}
    $body=@{username=$credential.UserName;password=$credential.GetNetworkCredential().Password}|ConvertTo-Json -Compress
    try { $login=Invoke-RestMethod -Uri "$origin/api/v1/admin/login" -Method Post -Headers $headers -ContentType 'application/json' -Body $body -SessionVariable labSession -TimeoutSec 10 } finally { $body=$null }
    if (-not $login.authenticated) { throw 'ADMIN_LOGIN_FAILED' }
    function Invoke-Lab([string]$method,[string]$path,$data=$null) {
        $options=@{Uri="$origin$path";Method=$method;Headers=$headers;WebSession=$labSession;TimeoutSec=120;ErrorAction='Stop'}
        if($null -ne $data){$options.ContentType='application/json';$options.Body=$data|ConvertTo-Json -Depth 40 -Compress}
        Invoke-RestMethod @options
    }
    try {
        $state=Invoke-Lab 'Get' '/api/v1/policy-authoring/state';$current=@($state.authorities|Where-Object organizationId -ceq 'ipsec-lab')
        if($current.Count -ne 1 -or $current[0].latestPublication.revision -ne 2 -or $current[0].latestPublication.policySha256 -cne $policyHash -or $current[0].independentTrust.trustSha256 -notmatch '^[a-f0-9]{64}$'){throw 'POLICY_STATE_MISMATCH'}
        $current=$current[0];$recovery=Invoke-Lab 'Get' '/api/v1/engine-setup/policy/recovery'
        if($recovery.manualReviewRequired){throw 'POLICY_RECOVERY_REQUIRED'}
        $target=@{organizationId='ipsec-lab';authorityId=$current.authorityId;revision=[uint64]2;policySha256=$policyHash;trustSha256=$current.independentTrust.trustSha256;reason=$reason;acceptSessionInterruption=$true}
        $stage=Invoke-Lab 'Post' '/api/v1/engine-setup/policy/stage' $target
        if(-not $stage.ok){throw 'POLICY_STAGE_FAILED'}
        if($stage.mode -ceq 'indexed') {
            if(-not $stage.staged -or $stage.policyRevision -ne 2 -or $stage.policySha256 -cne $policyHash){throw 'INDEXED_STAGE_MISMATCH'}
            return [pscustomobject]@{mode='indexed';policyRevision=$stage.policyRevision;policySha256=$stage.policySha256;engineVerified=$stage.engineVerified;applicationState=$stage.applicationState;utc=[datetime]::UtcNow.ToString('o')}
        }
        if($stage.mode -cne 'legacy'){throw 'UNKNOWN_STAGE_MODE'}
        $placement=@{organizationId='ipsec-lab';authorityId=$current.authorityId;revision=[uint64]2;acceptSameMachineCustody=$true;expectedPolicySha256=$policyHash;expectedTrustSha256=$current.independentTrust.trustSha256}
        $review=Invoke-Lab 'Post' '/api/v1/policy-authoring/trust/place/prepare' $placement
        if($review.confirmationSha256 -notmatch '^[a-f0-9]{64}$' -or $review.policySha256 -cne $policyHash -or $review.trustSha256 -cne $current.independentTrust.trustSha256 -or $review.signatureConsistent -ne $true){throw 'TRUST_REVIEW_MISMATCH'}
        $registered=Invoke-Lab 'Post' '/api/v1/policy-authoring/trust/place/confirm' @{request=$placement;confirmationSha256=$review.confirmationSha256}
        if(-not $registered.registered -or -not $registered.chainVerified -or $registered.policySha256 -cne $policyHash){throw 'TRUST_REGISTRATION_UNCONFIRMED'}
        $prepared=Invoke-Lab 'Post' '/api/v1/engine-setup/policy/prepare' @{organizationId='ipsec-lab';authorityId=$current.authorityId;reason=$reason;expectedPolicySha256=$policyHash;startWhenStopped=$true}
        if(-not $prepared.ok -or $prepared.policyRevision -ne 2 -or $prepared.policySha256 -cne $policyHash -or $prepared.confirmationSha256 -notmatch '^[a-f0-9]{64}$' -or $prepared.serviceInterruptionRequired -ne $true){throw 'ENGINE_REVIEW_MISMATCH'}
        $applied=Invoke-Lab 'Post' '/api/v1/engine-setup/policy/confirm' @{reviewId=$prepared.reviewId;confirmationSha256=$prepared.confirmationSha256;acceptInterruption=$true}
        if(-not $applied.ok -or $applied.policyRevision -ne 2 -or $applied.policySha256 -cne $policyHash){throw 'ENGINE_RESULT_MISMATCH'}
        [pscustomobject]@{mode='legacy';policyRevision=$applied.policyRevision;policySha256=$applied.policySha256;engineVerified=$applied.engineVerified;applicationState=$applied.applicationState;utc=[datetime]::UtcNow.ToString('o')}
    } finally { try { Invoke-Lab 'Post' '/api/v1/admin/logout' @{} | Out-Null } catch {} }
}
$result|ConvertTo-Json -Depth 4|Set-Content -LiteralPath (Join-Path $root 'windows-ipsec-grant-application.json') -Encoding UTF8
