[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
if($env:COMPUTERNAME -cne 'KERMARIA-SRV-01'){throw 'WRONG_HYPERV_HOST'}
$root='F:\KermariaVPN\VM\IPSEC-S2S-20261202'
$path=Join-Path $root 'windows-engine-start-after-hvci-1.0.57.json'
if(Test-Path -LiteralPath $path){throw 'RECEIPT_EXISTS'}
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
    $guard=Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard
    if(2 -notin @($guard.SecurityServicesRunning)){throw 'HVCI_NOT_RUNNING'}
    $service=Get-CimInstance Win32_Service -Filter "Name='KermariaVpnServerEngine'"
    if($service.State -cne 'Stopped'){throw 'ENGINE_NOT_STOPPED'}
    $origin='http://127.0.0.1:19149';$reason='Demarrage moteur fixture IPsec apres reprise HVCI';$headers=@{Origin=$origin;'X-Change-Reason'=$reason}
    $body=@{username=$credential.UserName;password=$credential.GetNetworkCredential().Password}|ConvertTo-Json -Compress
    try {$login=Invoke-RestMethod -Uri "$origin/api/v1/admin/login" -Method Post -Headers $headers -ContentType 'application/json' -Body $body -SessionVariable labSession -TimeoutSec 10} finally {$body=$null}
    if(-not $login.authenticated){throw 'ADMIN_LOGIN_FAILED'}
    try {
        $status=200;$response=$null;$errorReason=$null
        try {$response=Invoke-RestMethod -Uri "$origin/api/v1/engine-setup/provision/start" -Method Post -Headers $headers -WebSession $labSession -ContentType 'application/json' -Body (@{reason=$reason}|ConvertTo-Json -Compress) -TimeoutSec 90}
        catch {
            if($null -eq $_.Exception.Response){throw}
            $status=[int]$_.Exception.Response.StatusCode
            if($_.ErrorDetails.Message){try {$errorReason=($_.ErrorDetails.Message|ConvertFrom-Json).reason} catch {$errorReason='response_not_decoded'}}
        }
        $after=Get-CimInstance Win32_Service -Filter "Name='KermariaVpnServerEngine'"
        [pscustomobject]@{computer=$env:COMPUTERNAME;httpStatus=$status;ok=$response.ok;reason=if($errorReason){$errorReason}else{$response.reason};engineVerified=$response.engineVerified;serviceState=$after.State;serviceExitCode=$after.ExitCode;hvciRunning=$true;secureBoot=$true;utc=[datetime]::UtcNow.ToString('o')}
    } finally {try {Invoke-RestMethod -Uri "$origin/api/v1/admin/logout" -Method Post -Headers $headers -WebSession $labSession -TimeoutSec 10|Out-Null} catch {}}
}
$result|ConvertTo-Json -Depth 4|Set-Content -LiteralPath $path -Encoding UTF8
if($result.httpStatus -ne 200 -or -not $result.ok -or $result.serviceState -cne 'Running' -or -not $result.engineVerified){throw 'ENGINE_START_UNCONFIRMED'}
