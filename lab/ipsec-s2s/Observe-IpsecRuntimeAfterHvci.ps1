[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
if($env:COMPUTERNAME -cne 'KERMARIA-SRV-01'){throw 'WRONG_HYPERV_HOST'}
$root='F:\KermariaVPN\VM\IPSEC-S2S-20261202'
$vm=Get-VM -Id '85e509cf-fc64-42de-92bd-f7aa3da20516'
if($vm.Name -cne 'KVP-IPSEC-S2S-WINDOWS' -or $vm.State -ne 'Running'){throw 'VM_SCOPE_MISMATCH'}
$a=@(Get-VMNetworkAdapter -VM $vm)
if($a.Count -ne 2 -or @($a|Where-Object {$_.SwitchName -notin @('KVP-IPSEC-S2S-WAN','KVP-IPSEC-S2S-LAN-A') -or (Get-VMSwitch -Id $_.SwitchId).SwitchType -ne 'Private'}).Count){throw 'NETWORK_SCOPE_MISMATCH'}
$vault=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KermariaQualification-IPsec-S2S'
$guest=Import-Clixml -LiteralPath (Join-Path $vault 'Server.cred.xml');$admin=Import-Clixml -LiteralPath (Join-Path $vault 'ProductAdminObserved.cred.xml')
$result=Invoke-Command -VMId $vm.Id -Credential $guest -ArgumentList $admin -ScriptBlock {
    param($credential)
    $ErrorActionPreference='Stop'
    if($env:COMPUTERNAME -cne 'KVP-S2S-WIN' -or (Get-CimInstance Win32_ComputerSystem).PartOfDomain -or -not (Confirm-SecureBootUEFI) -or @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count){throw 'GUEST_SCOPE_MISMATCH'}
    $origin='http://127.0.0.1:19149';$headers=@{Origin=$origin;'X-Change-Reason'='Observation moteur IPsec apres reprise HVCI'}
    $body=@{username=$credential.UserName;password=$credential.GetNetworkCredential().Password}|ConvertTo-Json -Compress
    try {$login=Invoke-RestMethod -Uri "$origin/api/v1/admin/login" -Method Post -Headers $headers -ContentType 'application/json' -Body $body -SessionVariable labSession -TimeoutSec 10} finally {$body=$null}
    if(-not $login.authenticated){throw 'ADMIN_LOGIN_FAILED'}
    try {
        $info=Invoke-RestMethod -Uri "$origin/api/v1/engine-setup/provision/info" -Headers $headers -WebSession $labSession -TimeoutSec 30
        $connection=Invoke-RestMethod -Uri "$origin/api/v1/engine-connection" -Headers $headers -WebSession $labSession -TimeoutSec 15
        $runtime=Invoke-RestMethod -Uri "$origin/api/v1/site-to-site/runtime?organizationId=ipsec-lab" -Headers $headers -WebSession $labSession -TimeoutSec 45
        [pscustomobject]@{computer=$env:COMPUTERNAME;serviceState=$info.serviceState;owned=$info.owned;policyStatus=$info.policyStatus;connectionConfigured=$connection.configured;connectionRevision=$connection.revision;runtimeAvailable=$runtime.available;runtimeError=$runtime.error;tunnels=@($runtime.tunnels|Select-Object tunnelId,configurationSha256,state,uptimeSeconds,bytesIn,bytesOut);utc=[datetime]::UtcNow.ToString('o')}
    } finally {try {Invoke-RestMethod -Uri "$origin/api/v1/admin/logout" -Method Post -Headers $headers -WebSession $labSession -TimeoutSec 10|Out-Null} catch {}}
}
$path=Join-Path $root 'windows-runtime-after-hvci-1.0.57.json'
if(Test-Path -LiteralPath $path){throw 'RECEIPT_EXISTS'}
$result|ConvertTo-Json -Depth 6|Set-Content -LiteralPath $path -Encoding UTF8
