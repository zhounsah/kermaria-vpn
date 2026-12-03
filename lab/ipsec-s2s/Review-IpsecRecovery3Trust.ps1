[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
if($env:COMPUTERNAME -cne 'KERMARIA-SRV-01'){throw 'WRONG_HYPERV_HOST'}
$root='F:\KermariaVPN\VM\IPSEC-S2S-20261202';$out=Join-Path $root 'windows-recovery3-trust-review.json'
if(Test-Path -LiteralPath $out){throw 'RECEIPT_EXISTS'}
$published=Get-Content -Raw -LiteralPath (Join-Path $root 'windows-recover-expired-publication-3.json')|ConvertFrom-Json
if($published.organization -cne 'ipsec-lab' -or $published.operation -cne 'RECOVER_EXPIRED' -or $published.revision -ne 3 -or $published.policySha256 -cne '563c1807f96233732eeabf21297377cd02a3bf788941188872bd098ccde11554' -or $published.customPortDraftAuthorized){throw 'RECOVERY_SCOPE_MISMATCH'}
$vm=Get-VM -Id '85e509cf-fc64-42de-92bd-f7aa3da20516'
if($vm.Name -cne 'KVP-IPSEC-S2S-WINDOWS' -or $vm.State -ne 'Running'){throw 'VM_SCOPE_MISMATCH'}
$a=@(Get-VMNetworkAdapter -VM $vm)
if($a.Count -ne 2 -or @($a|Where-Object {$_.SwitchName -notin @('KVP-IPSEC-S2S-WAN','KVP-IPSEC-S2S-LAN-A') -or (Get-VMSwitch -Id $_.SwitchId).SwitchType -ne 'Private'}).Count){throw 'NETWORK_SCOPE_MISMATCH'}
$vault=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KermariaQualification-IPsec-S2S'
$guest=Import-Clixml -LiteralPath (Join-Path $vault 'Server.cred.xml');$admin=Import-Clixml -LiteralPath (Join-Path $vault 'ProductAdminObserved.cred.xml')
$result=Invoke-Command -VMId $vm.Id -Credential $guest -ArgumentList $admin,$published.policySha256 -ScriptBlock {
    param($credential,$policyHash)
    $ErrorActionPreference='Stop'
    if($env:COMPUTERNAME -cne 'KVP-S2S-WIN' -or (Get-CimInstance Win32_ComputerSystem).PartOfDomain -or -not (Confirm-SecureBootUEFI) -or @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count){throw 'GUEST_SCOPE_MISMATCH'}
    $origin='http://127.0.0.1:19149';$headers=@{Origin=$origin;'X-Change-Reason'='Revue seule de la reprise signee fixture IPsec'}
    $body=@{username=$credential.UserName;password=$credential.GetNetworkCredential().Password}|ConvertTo-Json -Compress
    try {$login=Invoke-RestMethod -Uri "$origin/api/v1/admin/login" -Method Post -Headers $headers -ContentType 'application/json' -Body $body -SessionVariable labSession -TimeoutSec 10} finally {$body=$null}
    if(-not $login.authenticated){throw 'ADMIN_LOGIN_FAILED'}
    try {
        $state=Invoke-RestMethod -Uri "$origin/api/v1/policy-authoring/state" -Headers $headers -WebSession $labSession -TimeoutSec 60
        $authorities=@($state.authorities|Where-Object organizationId -ceq 'ipsec-lab')
        if($authorities.Count -ne 1){throw 'AUTHORITY_SCOPE_MISMATCH'}
        $current=$authorities[0];$trust=$current.independentTrust
        if($current.latestPublication.revision -ne 3 -or $current.latestPublication.policySha256 -cne $policyHash -or $trust.checkpoint.revision -ne 2 -or -not $trust.pinsVerified -or -not $trust.chainVerified -or $trust.trustSha256 -notmatch '^[a-f0-9]{64}$'){throw 'REVIEW_BASELINE_MISMATCH'}
        $request=@{organizationId='ipsec-lab';authorityId=$current.authorityId;revision=3;acceptSameMachineCustody=$true;expectedPolicySha256=$policyHash;expectedTrustSha256=$trust.trustSha256}
        try {$review=Invoke-RestMethod -Uri "$origin/api/v1/policy-authoring/trust/place/prepare" -Method Post -Headers $headers -WebSession $labSession -ContentType 'application/json' -Body ($request|ConvertTo-Json -Compress) -TimeoutSec 90}
        catch {
            $status=0;$code='unavailable';if($null -ne $_.Exception.Response){$status=[int]$_.Exception.Response.StatusCode}
            if($_.ErrorDetails.Message){try {$parsed=$_.ErrorDetails.Message|ConvertFrom-Json;if($parsed.error -match '^[a-z0-9_-]{1,120}$'){$code=$parsed.error}elseif($parsed.reason -match '^[a-z0-9_-]{1,120}$'){$code=$parsed.reason}} catch {}}
            throw "RECOVERY_REVIEW_HTTP_${status}_$code"
        }
        if($review.confirmationSha256 -notmatch '^[a-f0-9]{64}$' -or $review.policySha256 -cne $policyHash -or $review.trustSha256 -cne $trust.trustSha256 -or $review.signatureConsistent -ne $true -or $review.trustInstalled -ne $false -or $review.engineModified -ne $false){throw 'RECOVERY_REVIEW_UNCONFIRMED'}
        [pscustomobject]@{computer=$env:COMPUTERNAME;organization='ipsec-lab';revision=3;policySha256=$policyHash;signatureConsistent=$review.signatureConsistent;trustSha256=$review.trustSha256;checkpointSha256=$review.checkpointSha256;trustInstalled=$review.trustInstalled;engineModified=$review.engineModified;checkpointPlaced=$false;utc=[datetime]::UtcNow.ToString('o')}
    } finally {try {Invoke-RestMethod -Uri "$origin/api/v1/admin/logout" -Method Post -Headers $headers -WebSession $labSession -TimeoutSec 10|Out-Null} catch {}}
}
$result|ConvertTo-Json -Depth 4|Set-Content -LiteralPath $out -Encoding UTF8
