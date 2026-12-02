[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -cne 'KERMARIA-SRV-01') { throw 'WRONG_HYPERV_HOST' }
$root='F:\KermariaVPN\VM\IPSEC-S2S-20261202'
$vm=Get-VM -Id '85e509cf-fc64-42de-92bd-f7aa3da20516'
if ($vm.Name -cne 'KVP-IPSEC-S2S-WINDOWS' -or $vm.State -ne 'Running') { throw 'VM_SCOPE_MISMATCH' }
$vault=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KermariaQualification-IPsec-S2S'
$guestCredential=Import-Clixml -LiteralPath (Join-Path $vault 'Server.cred.xml')
$productCredential=Import-Clixml -LiteralPath (Join-Path $vault 'ProductAdminObserved.cred.xml')
if ($productCredential.UserName -cne 'ipsecadipsecadmin') { throw 'ADMIN_IDENTITY_MISMATCH' }
$result=Invoke-Command -VMId $vm.Id -Credential $guestCredential -ArgumentList $productCredential -ScriptBlock {
    param($credential)
    $ErrorActionPreference='Stop'
    $origin='http://127.0.0.1:19149'
    $headers=@{Origin=$origin;'X-Change-Reason'='Recette IPsec isolee'}
    $product=Invoke-RestMethod -Uri "$origin/api/v1/product" -TimeoutSec 10
    if (-not $product.administratorConfigured -or $product.authenticationMode -cne 'password') { throw 'ADMIN_NOT_CONFIGURED' }
    $body=@{username=$credential.UserName;password=$credential.GetNetworkCredential().Password}|ConvertTo-Json -Compress
    try { $login=Invoke-RestMethod -Uri "$origin/api/v1/admin/login" -Method Post -Headers $headers -ContentType 'application/json' -Body $body -SessionVariable labSession -TimeoutSec 10 } finally { $body=$null }
    if (-not $login.authenticated) { throw 'ADMIN_LOGIN_FAILED' }
    try {
        $configuration=Invoke-RestMethod -Uri "$origin/api/v1/configuration" -Headers $headers -WebSession $labSession -TimeoutSec 10
        [pscustomobject]@{authenticated=$true;administratorConfigured=$product.administratorConfigured;authenticationMode=$product.authenticationMode;configurationRevision=$configuration.revision;organizations=@($configuration.organizations).Count;hubs=@($configuration.hubs).Count;utc=[datetime]::UtcNow.ToString('o')}
    } finally { try { Invoke-RestMethod -Uri "$origin/api/v1/admin/logout" -Method Post -Headers $headers -WebSession $labSession -TimeoutSec 10 | Out-Null } catch {} }
}
$result | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $root 'windows-console-observation.json') -Encoding UTF8
