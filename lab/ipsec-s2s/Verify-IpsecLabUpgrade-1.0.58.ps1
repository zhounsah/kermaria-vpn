[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
if($env:COMPUTERNAME -cne 'KERMARIA-SRV-01'){throw 'WRONG_HYPERV_HOST'}
$root='F:\KermariaVPN\VM\IPSEC-S2S-20261202';$out=Join-Path $root 'windows-msi-lab-continuity-1.0.58.json'
if(Test-Path -LiteralPath $out){throw 'RECEIPT_EXISTS'}
$vm=Get-VM -Id '85e509cf-fc64-42de-92bd-f7aa3da20516'
if($vm.Name -cne 'KVP-IPSEC-S2S-WINDOWS' -or $vm.State -ne 'Running'){throw 'VM_SCOPE_MISMATCH'}
$adapters=@(Get-VMNetworkAdapter -VM $vm)
if($adapters.Count -ne 2 -or @($adapters|Where-Object {$_.SwitchName -notin @('KVP-IPSEC-S2S-WAN','KVP-IPSEC-S2S-LAN-A') -or (Get-VMSwitch -Id $_.SwitchId).SwitchType -ne 'Private'}).Count){throw 'NETWORK_SCOPE_MISMATCH'}
$receipt=Get-Content -Raw -LiteralPath (Join-Path $root 'windows-msi-lab-1.0.58.json')|ConvertFrom-Json
if($receipt.exitCode -ne 0 -or $receipt.signature -cne 'Valid' -or @($receipt.after).Count -ne 1 -or $receipt.after[0].DisplayVersion -cne '1.0.58'){throw 'UPGRADE_UNCONFIRMED'}
$vault=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KermariaQualification-IPsec-S2S'
$guest=Import-Clixml -LiteralPath (Join-Path $vault 'Server.cred.xml');$admin=Import-Clixml -LiteralPath (Join-Path $vault 'ProductAdminObserved.cred.xml')
$result=Invoke-Command -VMId $vm.Id -Credential $guest -ArgumentList $admin -ScriptBlock {
    param($credential)
    $ErrorActionPreference='Stop'
    if($env:COMPUTERNAME -cne 'KVP-S2S-WIN' -or (Get-CimInstance Win32_ComputerSystem).PartOfDomain -or -not (Confirm-SecureBootUEFI) -or @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count){throw 'GUEST_SCOPE_MISMATCH'}
    $guard=Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard
    $origin='http://127.0.0.1:19149';$headers=@{Origin=$origin;'X-Change-Reason'='Verification maintenance fixture IPsec isolee'}
    $body=@{username=$credential.UserName;password=$credential.GetNetworkCredential().Password}|ConvertTo-Json -Compress
    try {$login=Invoke-RestMethod -Uri "$origin/api/v1/admin/login" -Method Post -Headers $headers -ContentType 'application/json' -Body $body -SessionVariable labSession -TimeoutSec 10} finally {$body=$null}
    if(-not $login.authenticated){throw 'ADMIN_LOGIN_FAILED'}
    try {
        $drafts=Invoke-RestMethod -Uri "$origin/api/v1/site-to-site?organizationId=ipsec-lab" -Headers $headers -WebSession $labSession -TimeoutSec 15
        $state=Invoke-RestMethod -Uri "$origin/api/v1/policy-authoring/state" -Headers $headers -WebSession $labSession -TimeoutSec 60
        $recovery=Invoke-RestMethod -Uri "$origin/api/v1/engine-setup/policy/recovery" -Headers $headers -WebSession $labSession -TimeoutSec 15
        $info=Invoke-RestMethod -Uri "$origin/api/v1/engine-setup/provision/info" -Headers $headers -WebSession $labSession -TimeoutSec 20
        $authority=@($state.authorities|Where-Object organizationId -ceq 'ipsec-lab')
        if($authority.Count -ne 1){throw 'AUTHORITY_SCOPE_MISMATCH'}
        $policy=Invoke-RestMethod -Uri "$origin/api/v1/policy-authoring/authorities/$($authority[0].authorityId)/engine-policy" -Headers $headers -WebSession $labSession -TimeoutSec 30
        $items=@($drafts.tunnels|ForEach-Object {[pscustomobject]@{tunnelId=$_.configuration.tunnel_id;hash=$_.configurationSha256;hasPreSharedKey=$_.hasPreSharedKey}})
        $ike=Get-CimInstance Win32_Service -Filter "Name='IKEEXT'"
        [pscustomobject]@{authenticated=$true;draftRevision=$drafts.revision;drafts=$items;publicationRevision=$authority[0].latestPublication.revision;checkpointRevision=$authority[0].independentTrust.checkpoint.revision;manualReviewRequired=$recovery.manualReviewRequired;engineState=$info.serviceState;policyRevision=$policy.policyRevision;policyHash=$policy.policySha256;applicationState=$policy.applicationState;ikeExtState=$ike.State;hvciRunning=(2 -in @($guard.SecurityServicesRunning));secureBoot=$true;utc=[datetime]::UtcNow.ToString('o')}
    } finally {try {Invoke-RestMethod -Uri "$origin/api/v1/admin/logout" -Method Post -Headers $headers -WebSession $labSession -TimeoutSec 10|Out-Null} catch {}}
}
$result|ConvertTo-Json -Depth 6|Set-Content -LiteralPath $out -Encoding UTF8
$old=@($result.drafts|Where-Object {$_.tunnelId -ceq 'ipsec-lab-tunnel' -and $_.hash -ceq '282846d66b3fcacd3c54d4f3c520f19297e814b80c7a967787e328a62cd606fb' -and $_.hasPreSharedKey})
$new=@($result.drafts|Where-Object {$_.tunnelId -ceq 'ipsec-lab-port-tunnel' -and $_.hash -ceq '954f7fbb113feee850a3df1763dcda741b2260a362ff846a0f0d4147431a4e0e' -and $_.hasPreSharedKey})
if($result.draftRevision -ne 2 -or @($result.drafts).Count -ne 2 -or $old.Count -ne 1 -or $new.Count -ne 1 -or $result.manualReviewRequired -or $result.engineState -cne 'Running' -or $result.ikeExtState -cne 'Running' -or -not $result.hvciRunning){throw 'UPGRADE_CONTINUITY_UNCONFIRMED'}
