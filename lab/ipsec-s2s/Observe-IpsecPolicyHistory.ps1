[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
if($env:COMPUTERNAME -cne 'KERMARIA-SRV-01'){throw 'WRONG_HYPERV_HOST'}
$root='F:\KermariaVPN\VM\IPSEC-S2S-20261202'
$out=Join-Path $root 'windows-policy-history-observation-1.0.57.json'
if(Test-Path -LiteralPath $out){throw 'RECEIPT_EXISTS'}
$vm=Get-VM -Id '85e509cf-fc64-42de-92bd-f7aa3da20516'
if($vm.Name -cne 'KVP-IPSEC-S2S-WINDOWS' -or $vm.State -ne 'Running'){throw 'VM_SCOPE_MISMATCH'}
$a=@(Get-VMNetworkAdapter -VM $vm)
if($a.Count -ne 2 -or @($a|Where-Object {$_.SwitchName -notin @('KVP-IPSEC-S2S-WAN','KVP-IPSEC-S2S-LAN-A') -or (Get-VMSwitch -Id $_.SwitchId).SwitchType -ne 'Private'}).Count){throw 'NETWORK_SCOPE_MISMATCH'}
$fixture=Get-Content -Raw -LiteralPath (Join-Path $root 'windows-policy-fixture.json')|ConvertFrom-Json
if($fixture.organization -cne 'ipsec-lab' -or $fixture.authorityId -notmatch '^[a-f0-9]{32}$'){throw 'FIXTURE_SCOPE_MISMATCH'}
$vault=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KermariaQualification-IPsec-S2S'
$guest=Import-Clixml -LiteralPath (Join-Path $vault 'Server.cred.xml');$admin=Import-Clixml -LiteralPath (Join-Path $vault 'ProductAdminObserved.cred.xml')
$result=Invoke-Command -VMId $vm.Id -Credential $guest -ArgumentList $admin,$fixture.authorityId -ScriptBlock {
    param($credential,$authority)
    $ErrorActionPreference='Stop'
    if($env:COMPUTERNAME -cne 'KVP-S2S-WIN' -or (Get-CimInstance Win32_ComputerSystem).PartOfDomain -or @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count){throw 'GUEST_SCOPE_MISMATCH'}
    $origin='http://127.0.0.1:19149';$headers=@{Origin=$origin;'X-Change-Reason'='Lecture historique politique fixture IPsec'}
    $body=@{username=$credential.UserName;password=$credential.GetNetworkCredential().Password}|ConvertTo-Json -Compress
    try {$login=Invoke-RestMethod -Uri "$origin/api/v1/admin/login" -Method Post -Headers $headers -ContentType 'application/json' -Body $body -SessionVariable labSession -TimeoutSec 10} finally {$body=$null}
    if(-not $login.authenticated){throw 'ADMIN_LOGIN_FAILED'}
    try {
        $history=$null;$errorStatus=$null;$errorReason=$null
        try {$history=Invoke-RestMethod -Uri "$origin/api/v1/policy-authoring/authorities/$authority/history" -Headers $headers -WebSession $labSession -TimeoutSec 60}
        catch {if($null -eq $_.Exception.Response){throw};$errorStatus=[int]$_.Exception.Response.StatusCode;if($_.ErrorDetails.Message){try {$errorReason=($_.ErrorDetails.Message|ConvertFrom-Json).error} catch {$errorReason='response_not_decoded'}}}
        $recovery=Invoke-RestMethod -Uri "$origin/api/v1/engine-setup/policy/recovery" -Headers $headers -WebSession $labSession -TimeoutSec 15
        $observed=Invoke-RestMethod -Uri "$origin/api/v1/policy-authoring/authorities/$authority/engine-policy" -Headers $headers -WebSession $labSession -TimeoutSec 30
        [pscustomobject]@{computer=$env:COMPUTERNAME;historyStatus=if($null -eq $errorStatus){200}else{$errorStatus};historyError=$errorReason;chainVerified=$history.chainVerified;expired=$history.expired;publications=@($history.publications|Select-Object revision,issuedAt,expiresAt,policySha256);recoveryManual=$recovery.manualReviewRequired;indexedPolicyChange=$recovery.indexedPolicyChange;observedRevision=$observed.policyRevision;observedHash=$observed.policySha256;applicationState=$observed.applicationState;utc=[datetime]::UtcNow.ToString('o')}
    } finally {try {Invoke-RestMethod -Uri "$origin/api/v1/admin/logout" -Method Post -Headers $headers -WebSession $labSession -TimeoutSec 10|Out-Null} catch {}}
}
$result|ConvertTo-Json -Depth 7|Set-Content -LiteralPath $out -Encoding UTF8
