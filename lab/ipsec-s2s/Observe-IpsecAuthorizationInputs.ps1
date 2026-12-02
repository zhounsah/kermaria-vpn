[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
if($env:COMPUTERNAME -cne 'KERMARIA-SRV-01'){throw 'WRONG_HYPERV_HOST'}
$root='F:\KermariaVPN\VM\IPSEC-S2S-20261202';$out=Join-Path $root 'windows-custom-authorization-inputs.json'
if(Test-Path -LiteralPath $out){throw 'RECEIPT_EXISTS'}
$draft=Get-Content -Raw -LiteralPath (Join-Path $root 'windows-custom-port-draft-157.json')|ConvertFrom-Json
if($draft.organization -cne 'ipsec-lab' -or $draft.tunnelId -cne 'ipsec-lab-port-tunnel' -or $draft.configurationSha256 -notmatch '^[a-f0-9]{64}$'){throw 'DRAFT_SCOPE_MISMATCH'}
$vm=Get-VM -Id '85e509cf-fc64-42de-92bd-f7aa3da20516'
if($vm.Name -cne 'KVP-IPSEC-S2S-WINDOWS' -or $vm.State -ne 'Running'){throw 'VM_SCOPE_MISMATCH'}
$a=@(Get-VMNetworkAdapter -VM $vm)
if($a.Count -ne 2 -or @($a|Where-Object {$_.SwitchName -notin @('KVP-IPSEC-S2S-WAN','KVP-IPSEC-S2S-LAN-A') -or (Get-VMSwitch -Id $_.SwitchId).SwitchType -ne 'Private'}).Count){throw 'NETWORK_SCOPE_MISMATCH'}
$vault=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KermariaQualification-IPsec-S2S'
$guest=Import-Clixml -LiteralPath (Join-Path $vault 'Server.cred.xml');$admin=Import-Clixml -LiteralPath (Join-Path $vault 'ProductAdminObserved.cred.xml')
$result=Invoke-Command -VMId $vm.Id -Credential $guest -ArgumentList $admin,$draft.configurationSha256 -ScriptBlock {
    param($credential,$hash)
    $ErrorActionPreference='Stop'
    if($env:COMPUTERNAME -cne 'KVP-S2S-WIN' -or (Get-CimInstance Win32_ComputerSystem).PartOfDomain -or @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count){throw 'GUEST_SCOPE_MISMATCH'}
    $origin='http://127.0.0.1:19149';$headers=@{Origin=$origin;'X-Change-Reason'='Observation autorisation fixture IPsec'}
    $body=@{username=$credential.UserName;password=$credential.GetNetworkCredential().Password}|ConvertTo-Json -Compress
    try {$login=Invoke-RestMethod -Uri "$origin/api/v1/admin/login" -Method Post -Headers $headers -ContentType 'application/json' -Body $body -SessionVariable labSession -TimeoutSec 10} finally {$body=$null}
    if(-not $login.authenticated){throw 'ADMIN_LOGIN_FAILED'}
    try {
        $state=Invoke-RestMethod -Uri "$origin/api/v1/policy-authoring/state" -Headers $headers -WebSession $labSession -TimeoutSec 60
        $authority=@($state.authorities|Where-Object organizationId -ceq 'ipsec-lab')
        if($authority.Count -ne 1){throw 'AUTHORITY_SCOPE_MISMATCH'}
        $drafts=Invoke-RestMethod -Uri "$origin/api/v1/site-to-site?organizationId=ipsec-lab" -Headers $headers -WebSession $labSession -TimeoutSec 10
        $selected=@($drafts.tunnels|Where-Object {$_.configuration.tunnel_id -ceq 'ipsec-lab-port-tunnel' -and $_.configurationSha256 -ceq $hash})
        if($selected.Count -ne 1){throw 'DRAFT_CHANGED'}
        $document=Invoke-WebRequest -Uri "$origin/api/v1/site-to-site/document?organizationId=ipsec-lab&tunnelId=ipsec-lab-port-tunnel&configurationSha256=$hash" -Headers $headers -WebSession $labSession -UseBasicParsing -TimeoutSec 15
        $bytes=[Text.Encoding]::UTF8.GetBytes($document.Content);$observed=([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($bytes))).Replace('-','').ToLowerInvariant()
        if($observed -cne $hash){throw 'DOCUMENT_HASH_MISMATCH'}
        [pscustomobject]@{computer=$env:COMPUTERNAME;draftHash=$observed;configurationJson=$document.Content;policyRevision=$authority[0].latestPublication.revision;policyExpiresAt=$authority[0].latestPublication.expiresAt;enginePreparationReady=$authority[0].enginePreparationReady;trustState=$authority[0].trustState;trustExpired=$authority[0].independentTrust.expired;chainVerified=$authority[0].independentTrust.chainVerified;utc=[datetime]::UtcNow.ToString('o')}
    } finally {try {Invoke-RestMethod -Uri "$origin/api/v1/admin/logout" -Method Post -Headers $headers -WebSession $labSession -TimeoutSec 10|Out-Null} catch {}}
}
$result|ConvertTo-Json -Depth 6|Set-Content -LiteralPath $out -Encoding UTF8
