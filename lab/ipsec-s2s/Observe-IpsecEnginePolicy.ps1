[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
if ($env:COMPUTERNAME -cne 'KERMARIA-SRV-01') { throw 'WRONG_HYPERV_HOST' }
$root='F:\KermariaVPN\VM\IPSEC-S2S-20261202'
$vm=Get-VM -Id '85e509cf-fc64-42de-92bd-f7aa3da20516'
if ($vm.Name -cne 'KVP-IPSEC-S2S-WINDOWS' -or $vm.State -ne 'Running') { throw 'VM_SCOPE_MISMATCH' }
$fixture=Get-Content -LiteralPath (Join-Path $root 'windows-policy-fixture.json') -Raw | ConvertFrom-Json
if ($fixture.organization -cne 'ipsec-lab' -or $fixture.authorityId -notmatch '^[a-f0-9]{32}$') { throw 'FIXTURE_SCOPE_MISMATCH' }
$vault=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KermariaQualification-IPsec-S2S'
$guest=Import-Clixml -LiteralPath (Join-Path $vault 'Server.cred.xml');$admin=Import-Clixml -LiteralPath (Join-Path $vault 'ProductAdminObserved.cred.xml')
$result=Invoke-Command -VMId $vm.Id -Credential $guest -ArgumentList $admin,$fixture.authorityId -ScriptBlock {
    param($credential,$authority)
    $ErrorActionPreference='Stop'
    $origin='http://127.0.0.1:19149';$headers=@{Origin=$origin;'X-Change-Reason'='Lecture etat moteur fixture IPsec isolee'}
    $body=@{username=$credential.UserName;password=$credential.GetNetworkCredential().Password}|ConvertTo-Json -Compress
    try { $login=Invoke-RestMethod -Uri "$origin/api/v1/admin/login" -Method Post -Headers $headers -ContentType 'application/json' -Body $body -SessionVariable labSession -TimeoutSec 10 } finally { $body=$null }
    if (-not $login.authenticated) { throw 'ADMIN_LOGIN_FAILED' }
    try {
        $observed=Invoke-RestMethod -Uri "$origin/api/v1/policy-authoring/authorities/$authority/engine-policy" -Headers $headers -WebSession $labSession -TimeoutSec 30
        [pscustomobject]@{organizationId=$observed.organizationId;authorityId=$observed.authorityId;observationAvailable=$observed.observationAvailable;policyRevision=$observed.policyRevision;policySha256=$observed.policySha256;applicationState=$observed.applicationState;engineState=$observed.engineState;utc=[datetime]::UtcNow.ToString('o')}
    } finally { try { Invoke-RestMethod -Uri "$origin/api/v1/admin/logout" -Method Post -Headers $headers -WebSession $labSession -TimeoutSec 10 | Out-Null } catch {} }
}
$result|ConvertTo-Json -Depth 4|Set-Content -LiteralPath (Join-Path $root 'windows-engine-policy-observation.json') -Encoding UTF8
