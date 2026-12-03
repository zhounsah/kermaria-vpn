[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
if ($env:COMPUTERNAME -cne 'KERMARIA-SRV-01') { throw 'WRONG_HYPERV_HOST' }
$root='F:\KermariaVPN\VM\IPSEC-S2S-20261202'
$vm=Get-VM -Id '85e509cf-fc64-42de-92bd-f7aa3da20516'
if ($vm.Name -cne 'KVP-IPSEC-S2S-WINDOWS' -or $vm.State -ne 'Running') { throw 'VM_SCOPE_MISMATCH' }
if (-not (Test-Path -LiteralPath (Join-Path $root 'windows-console-observation.json'))) { throw 'CONSOLE_OBSERVATION_MISSING' }
$vault=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KermariaQualification-IPsec-S2S'
$guest=Import-Clixml -LiteralPath (Join-Path $vault 'Server.cred.xml')
$admin=Import-Clixml -LiteralPath (Join-Path $vault 'ProductAdminObserved.cred.xml')
$result=Invoke-Command -VMId $vm.Id -Credential $guest -ArgumentList $admin -ScriptBlock {
    param($credential)
    $ErrorActionPreference='Stop'
    if ($env:COMPUTERNAME -cne 'KVP-S2S-WIN' -or (Get-CimInstance Win32_ComputerSystem).PartOfDomain -or @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count) { throw 'GUEST_SCOPE_MISMATCH' }
    $origin='http://127.0.0.1:19149'; $headers=@{Origin=$origin;'X-Change-Reason'='Creation fixture IPsec isolee'}
    $body=@{username=$credential.UserName;password=$credential.GetNetworkCredential().Password}|ConvertTo-Json -Compress
    try { $login=Invoke-RestMethod -Uri "$origin/api/v1/admin/login" -Method Post -Headers $headers -ContentType 'application/json' -Body $body -SessionVariable labSession -TimeoutSec 10 } finally { $body=$null }
    if (-not $login.authenticated) { throw 'ADMIN_LOGIN_FAILED' }
    try {
        $config=Invoke-RestMethod -Uri "$origin/api/v1/configuration" -Headers $headers -WebSession $labSession -TimeoutSec 10
        if ($config.revision -ne 0 -or @($config.organizations).Count -ne 0 -or @($config.hubs).Count -ne 0) { throw 'FRESH_CONFIGURATION_MISMATCH' }
        $config.PSObject.Properties.Remove('dataConfigured')
        $config.organizations=@(@{id='ipsec-lab';name='IPsec isolated qualification'})
        $guard=$headers+@{'If-Match'='0';'Idempotency-Key'=[guid]::NewGuid().ToString()}
        $saved=Invoke-RestMethod -Uri "$origin/api/v1/configuration" -Method Put -Headers $guard -WebSession $labSession -ContentType 'application/json' -Body ($config|ConvertTo-Json -Depth 30 -Compress) -TimeoutSec 30
        if (@($saved.organizations).Count -ne 1 -or $saved.organizations[0].id -cne 'ipsec-lab' -or @($saved.hubs).Count -ne 0) { throw 'FIXTURE_CONFIGURATION_MISMATCH' }
        $drafts=Invoke-RestMethod -Uri "$origin/api/v1/site-to-site?organizationId=ipsec-lab" -Headers $headers -WebSession $labSession -TimeoutSec 10
        [pscustomobject]@{authenticated=$true;organization='ipsec-lab';configurationRevision=$saved.revision;draftRevision=$drafts.revision;draftCount=@($drafts.tunnels).Count;utc=[datetime]::UtcNow.ToString('o')}
    } finally { try { Invoke-RestMethod -Uri "$origin/api/v1/admin/logout" -Method Post -Headers $headers -WebSession $labSession -TimeoutSec 10 | Out-Null } catch {} }
}
$result | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $root 'windows-product-fixture.json') -Encoding UTF8
