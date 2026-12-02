[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
if ($env:COMPUTERNAME -cne 'KERMARIA-SRV-01') { throw 'WRONG_HYPERV_HOST' }
$root='F:\KermariaVPN\VM\IPSEC-S2S-20261202'
$vm=Get-VM -Id '85e509cf-fc64-42de-92bd-f7aa3da20516'
if ($vm.Name -cne 'KVP-IPSEC-S2S-WINDOWS' -or $vm.State -ne 'Running') { throw 'VM_SCOPE_MISMATCH' }
$vault=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KermariaQualification-IPsec-S2S'
$guest=Import-Clixml -LiteralPath (Join-Path $vault 'Server.cred.xml');$admin=Import-Clixml -LiteralPath (Join-Path $vault 'ProductAdminObserved.cred.xml')
$result=Invoke-Command -VMId $vm.Id -Credential $guest -ArgumentList $admin -ScriptBlock {
    param($credential)
    $ErrorActionPreference='Stop'
    $origin='http://127.0.0.1:19149';$headers=@{Origin=$origin;'X-Change-Reason'='Lecture politique fixture IPsec isolee'}
    $body=@{username=$credential.UserName;password=$credential.GetNetworkCredential().Password}|ConvertTo-Json -Compress
    try { $login=Invoke-RestMethod -Uri "$origin/api/v1/admin/login" -Method Post -Headers $headers -ContentType 'application/json' -Body $body -SessionVariable labSession -TimeoutSec 10 } finally { $body=$null }
    if (-not $login.authenticated) { throw 'ADMIN_LOGIN_FAILED' }
    try {
        $state=Invoke-RestMethod -Uri "$origin/api/v1/policy-authoring/state" -Headers $headers -WebSession $labSession -TimeoutSec 60
        $context=Invoke-RestMethod -Uri "$origin/api/v1/policy-authoring/context" -Method Post -Headers $headers -WebSession $labSession -ContentType 'application/json' -Body '{}' -TimeoutSec 10
        $recovery=Invoke-RestMethod -Uri "$origin/api/v1/engine-setup/policy/recovery" -Headers $headers -WebSession $labSession -TimeoutSec 10
        $engine=Invoke-RestMethod -Uri "$origin/api/v1/engine-setup/provision/info" -Headers $headers -WebSession $labSession -TimeoutSec 15
        $engineConfig=Get-Content -LiteralPath 'C:\ProgramData\KermariaVPN\Server\engine-provision\engine.json' -Raw | ConvertFrom-Json
        $policy=Get-Content -LiteralPath $engineConfig.policy_document -Raw | ConvertFrom-Json
        $disk=[pscustomobject]@{organization=$policy.organization_id;revision=$policy.revision;expiresAt=$policy.expires_at;policySha256=(Get-FileHash -LiteralPath $engineConfig.policy_document).Hash.ToLowerInvariant()}
        [pscustomobject]@{state=$state;context=$context;recovery=$recovery;engine=$engine;diskPolicy=$disk;utc=[datetime]::UtcNow.ToString('o')}
    } finally { try { Invoke-RestMethod -Uri "$origin/api/v1/admin/logout" -Method Post -Headers $headers -WebSession $labSession -TimeoutSec 10 | Out-Null } catch {} }
}
$result|ConvertTo-Json -Depth 30|Set-Content -LiteralPath (Join-Path $root 'windows-policy-state-after-apply-v4.json') -Encoding UTF8
