[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
if ($env:COMPUTERNAME -cne 'KERMARIA-SRV-01') { throw 'WRONG_HYPERV_HOST' }
$root='F:\KermariaVPN\VM\IPSEC-S2S-20261202'
$vm=Get-VM -Id '85e509cf-fc64-42de-92bd-f7aa3da20516'
if ($vm.Name -cne 'KVP-IPSEC-S2S-WINDOWS' -or $vm.State -ne 'Running') { throw 'VM_SCOPE_MISMATCH' }
$draft=Get-Content -LiteralPath (Join-Path $root 'windows-draft-fixture.json') -Raw | ConvertFrom-Json
if ($draft.organization -cne 'ipsec-lab' -or $draft.tunnelId -cne 'ipsec-lab-tunnel' -or $draft.configurationSha256 -notmatch '^[a-f0-9]{64}$') { throw 'DRAFT_SCOPE_MISMATCH' }
$vault=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KermariaQualification-IPsec-S2S'
$guest=Import-Clixml -LiteralPath (Join-Path $vault 'Server.cred.xml');$admin=Import-Clixml -LiteralPath (Join-Path $vault 'ProductAdminObserved.cred.xml')
$result=Invoke-Command -VMId $vm.Id -Credential $guest -ArgumentList $admin,$draft.configurationSha256 -ScriptBlock {
    param($credential,$draftHash)
    $ErrorActionPreference='Stop'
    if ($env:COMPUTERNAME -cne 'KVP-S2S-WIN' -or (Get-CimInstance Win32_ComputerSystem).PartOfDomain -or @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count) { throw 'GUEST_SCOPE_MISMATCH' }
    $origin='http://127.0.0.1:19149';$headers=@{Origin=$origin;'X-Change-Reason'='Autorisation explicite fixture IPsec isolee'}
    $body=@{username=$credential.UserName;password=$credential.GetNetworkCredential().Password}|ConvertTo-Json -Compress
    try { $login=Invoke-RestMethod -Uri "$origin/api/v1/admin/login" -Method Post -Headers $headers -ContentType 'application/json' -Body $body -SessionVariable labSession -TimeoutSec 10 } finally { $body=$null }
    if (-not $login.authenticated) { throw 'ADMIN_LOGIN_FAILED' }
    function Invoke-Lab([string]$method,[string]$path,$data=$null) {
        $requestOptions=@{Uri="$origin$path";Method=$method;Headers=$headers;WebSession=$labSession;TimeoutSec=90;ErrorAction='Stop'}
        if($null -ne $data){$requestOptions.ContentType='application/json';$requestOptions.Body=$data|ConvertTo-Json -Depth 40 -Compress}
        Invoke-RestMethod @requestOptions
    }
    try {
        $state=Invoke-Lab 'Get' '/api/v1/policy-authoring/state'
        $authority=@($state.authorities|Where-Object organizationId -ceq 'ipsec-lab')
        if ($authority.Count -ne 1 -or $authority[0].trustState -cne 'registered') { throw 'AUTHORITY_STATE_MISMATCH' }
        $current=$authority[0];$last=$current.latestPublication;$trust=$current.independentTrust
        if ($last.revision -ne 1 -or $trust.checkpoint.revision -ne 1 -or -not $last.policyAvailable -or -not $trust.pinsVerified -or -not $trust.chainVerified -or $last.policy.organizationId -cne 'ipsec-lab' -or ($null -ne $last.policy.ipsecTunnels -and @($last.policy.ipsecTunnels).Count -ne 0)) { throw 'POLICY_BASELINE_MISMATCH' }
        $drafts=Invoke-Lab 'Get' '/api/v1/site-to-site?organizationId=ipsec-lab'
        if (@($drafts.tunnels).Count -ne 1 -or $drafts.tunnels[0].configurationSha256 -cne $draftHash -or $drafts.tunnels[0].configuration.tunnel_id -cne 'ipsec-lab-tunnel') { throw 'DRAFT_CHANGED' }
        $context=Invoke-Lab 'Post' '/api/v1/policy-authoring/context' @{}
        $now=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds();$expiry=$now+3600
        $policy=$last.policy;$policy.revision=2;$policy.issuedAt=$now;$policy.expiresAt=$expiry
        $policy|Add-Member -NotePropertyName ipsecTunnels -NotePropertyValue @(@{tunnelId='ipsec-lab-tunnel';configurationSha256=$draftHash})
        $review=Invoke-Lab 'Post' '/api/v1/policy-authoring/revocation-review/hash' @{scope='fixture IPsec isolee';excludedAuthoritySha256=@($trust.excludedAuthoritySha256);requiredRevokedSubjects=@($trust.requiredRevokedSubjects)}
        if ($review.reviewSha256 -notmatch '^[a-f0-9]{64}$' -or $review.completenessVerified -ne $false) { throw 'REVOCATION_REVIEW_MISMATCH' }
        $hash=Invoke-Lab 'Post' '/api/v1/policy-authoring/hash' $policy
        if ($hash.policySha256 -notmatch '^[a-f0-9]{64}$') { throw 'POLICY_HASH_INVALID' }
        $approval=@{version=3;approvedAt=$now;expiresAt=$expiry;policyExpiresAt=$expiry;mode='PRODUCTION_NEW_INSTALLATION';operation='ADVANCE';authorityId=$current.authorityId;organizationId='ipsec-lab';owner=$context.owner;custodian=$context.custodianSid;policySha256=$hash.policySha256;profileSha256=$last.profileSha256;publicKeySha256=$current.publicKeySha256;baseCheckpoint=$trust.checkpoint;revocationReviewSha256=$review.reviewSha256;excludedAuthoritySha256=@($trust.excludedAuthoritySha256);requiredRevokedSubjects=@($trust.requiredRevokedSubjects)}
        $request=@{operation='publish';issuer=$null;publication=@{policy=$policy;approval=$approval;issuerPath=$current.issuerPath;publicKeyPath=$current.publicKeyPath;previousHistory=$last.historyPath;trustAnchor=$trust.trustPath;trustAnchorSha256=$trust.trustSha256}}
        $prepared=Invoke-Lab 'Post' '/api/v1/policy-authoring/prepare' $request
        if ($prepared.confirmationSha256 -notmatch '^[a-f0-9]{64}$' -or $prepared.policySha256 -cne $hash.policySha256) { throw 'REVIEW_MISMATCH' }
        $confirmed=Invoke-Lab 'Post' '/api/v1/policy-authoring/confirm' @{request=$request;confirmationSha256=$prepared.confirmationSha256}
        if ($confirmed.policySha256 -cne $hash.policySha256 -or -not $confirmed.historyPath) { throw 'PUBLICATION_UNCONFIRMED' }
        [pscustomobject]@{organization='ipsec-lab';tunnelId='ipsec-lab-tunnel';configurationSha256=$draftHash;revision=2;policySha256=$confirmed.policySha256;historyPath=$confirmed.historyPath;engineApplied=$false;utc=[datetime]::UtcNow.ToString('o')}
    } finally { try { Invoke-Lab 'Post' '/api/v1/admin/logout' @{} | Out-Null } catch {} }
}
$result|ConvertTo-Json -Depth 4|Set-Content -LiteralPath (Join-Path $root 'windows-ipsec-grant-publication.json') -Encoding UTF8
