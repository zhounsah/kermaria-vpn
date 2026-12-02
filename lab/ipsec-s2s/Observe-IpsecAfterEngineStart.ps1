[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
if ($env:COMPUTERNAME -cne 'KERMARIA-SRV-01') { throw 'WRONG_HYPERV_HOST' }
$root='F:\KermariaVPN\VM\IPSEC-S2S-20261202'
$vm=Get-VM -Id '85e509cf-fc64-42de-92bd-f7aa3da20516'
if ($vm.Name -cne 'KVP-IPSEC-S2S-WINDOWS' -or $vm.State -ne 'Running') { throw 'VM_SCOPE_MISMATCH' }
$receipt=Get-Content -LiteralPath (Join-Path $root 'windows-msi-lab-1.0.57.json') -Raw | ConvertFrom-Json
if ($receipt.exitCode -ne 0 -or $receipt.signature -cne 'Valid' -or @($receipt.after).Count -ne 1 -or $receipt.after[0].DisplayVersion -cne '1.0.57') { throw 'UPGRADE_UNCONFIRMED' }
$draft=Get-Content -LiteralPath (Join-Path $root 'windows-draft-fixture.json') -Raw | ConvertFrom-Json
if ($draft.configurationSha256 -notmatch '^[a-f0-9]{64}$' -or $draft.tunnelId -cne 'ipsec-lab-tunnel') { throw 'DRAFT_SCOPE_MISMATCH' }
$vault=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KermariaQualification-IPsec-S2S'
$guest=Import-Clixml -LiteralPath (Join-Path $vault 'Server.cred.xml');$admin=Import-Clixml -LiteralPath (Join-Path $vault 'ProductAdminObserved.cred.xml')
$result=Invoke-Command -VMId $vm.Id -Credential $guest -ArgumentList $admin,$draft.configurationSha256 -ScriptBlock {
    param($credential,$draftHash)
    $ErrorActionPreference='Stop'
    if ($env:COMPUTERNAME -cne 'KVP-S2S-WIN' -or (Get-CimInstance Win32_ComputerSystem).PartOfDomain -or -not (Confirm-SecureBootUEFI) -or @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count) { throw 'GUEST_SCOPE_MISMATCH' }
    $origin='http://127.0.0.1:19149';$headers=@{Origin=$origin;'X-Change-Reason'='Verification maintenance fixture IPsec isolee'}
    $body=@{username=$credential.UserName;password=$credential.GetNetworkCredential().Password}|ConvertTo-Json -Compress
    try { $login=Invoke-RestMethod -Uri "$origin/api/v1/admin/login" -Method Post -Headers $headers -ContentType 'application/json' -Body $body -SessionVariable labSession -TimeoutSec 10 } finally { $body=$null }
    if (-not $login.authenticated) { throw 'ADMIN_LOGIN_FAILED' }
    try {
        $configuration=Invoke-RestMethod -Uri "$origin/api/v1/configuration" -Headers $headers -WebSession $labSession -TimeoutSec 10
        $drafts=Invoke-RestMethod -Uri "$origin/api/v1/site-to-site?organizationId=ipsec-lab" -Headers $headers -WebSession $labSession -TimeoutSec 10
        $state=Invoke-RestMethod -Uri "$origin/api/v1/policy-authoring/state" -Headers $headers -WebSession $labSession -TimeoutSec 60
        $recovery=Invoke-RestMethod -Uri "$origin/api/v1/engine-setup/policy/recovery" -Headers $headers -WebSession $labSession -TimeoutSec 15
        $engine=Invoke-RestMethod -Uri "$origin/api/v1/engine-setup/provision/info" -Headers $headers -WebSession $labSession -TimeoutSec 20
        $authority=@($state.authorities|Where-Object organizationId -ceq 'ipsec-lab')
        if($authority.Count -ne 1){throw 'AUTHORITY_SCOPE_MISMATCH'}
        $policy=Invoke-RestMethod -Uri "$origin/api/v1/policy-authoring/authorities/$($authority[0].authorityId)/engine-policy" -Headers $headers -WebSession $labSession -TimeoutSec 30
        $ike=Get-CimInstance Win32_Service -Filter "Name='IKEEXT'"
        if($configuration.revision -ne 2 -or @($drafts.tunnels).Count -ne 1 -or $drafts.tunnels[0].configurationSha256 -cne $draftHash -or -not $drafts.tunnels[0].hasPreSharedKey -or $authority.Count -ne 1 -or $authority[0].latestPublication.revision -ne 2 -or $authority[0].independentTrust.checkpoint.revision -ne 2 -or $recovery.manualReviewRequired -or $engine.serviceState -cne 'Running' -or $ike.State -cne 'Running'){throw 'UPGRADE_CONTINUITY_UNCONFIRMED'}
        [pscustomobject]@{authenticated=$true;configurationRevision=$configuration.revision;draftRevision=$drafts.revision;draftSha256=$draftHash;hasPreSharedKey=$drafts.tunnels[0].hasPreSharedKey;publicationRevision=$authority[0].latestPublication.revision;checkpointRevision=$authority[0].independentTrust.checkpoint.revision;manualReviewRequired=$recovery.manualReviewRequired;engineState=$engine.serviceState;enginePolicy=@{observationAvailable=$policy.observationAvailable;policyRevision=$policy.policyRevision;policySha256=$policy.policySha256;applicationState=$policy.applicationState;engineState=$policy.engineState};ikeExtState=$ike.State;secureBoot=$true;utc=[datetime]::UtcNow.ToString('o')}
    } finally { try { Invoke-RestMethod -Uri "$origin/api/v1/admin/logout" -Method Post -Headers $headers -WebSession $labSession -TimeoutSec 10 | Out-Null } catch {} }
}
$result|ConvertTo-Json -Depth 5|Set-Content -LiteralPath (Join-Path $root 'windows-after-hvci-engine-start-observation-1.0.57.json') -Encoding UTF8
