[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
if($env:COMPUTERNAME -cne 'KERMARIA-SRV-01'){throw 'WRONG_HYPERV_HOST'}
$root='F:\KermariaVPN\VM\IPSEC-S2S-20261202';$out=Join-Path $root 'windows-custom-port-draft-157.json'
if(Test-Path -LiteralPath $out){throw 'RECEIPT_EXISTS'}
$vm=Get-VM -Id '85e509cf-fc64-42de-92bd-f7aa3da20516'
if($vm.Name -cne 'KVP-IPSEC-S2S-WINDOWS' -or $vm.State -ne 'Running'){throw 'VM_SCOPE_MISMATCH'}
$a=@(Get-VMNetworkAdapter -VM $vm)
if($a.Count -ne 2 -or @($a|Where-Object {$_.SwitchName -notin @('KVP-IPSEC-S2S-WAN','KVP-IPSEC-S2S-LAN-A') -or (Get-VMSwitch -Id $_.SwitchId).SwitchType -ne 'Private'}).Count){throw 'NETWORK_SCOPE_MISMATCH'}
$vault=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KermariaQualification-IPsec-S2S'
$guest=Import-Clixml -LiteralPath (Join-Path $vault 'Server.cred.xml');$admin=Import-Clixml -LiteralPath (Join-Path $vault 'ProductAdminObserved.cred.xml');$psk=Import-Clixml -LiteralPath (Join-Path $vault 'SitePeerPsk.cred.xml')
if($psk.UserName -cne 'ipsec-lab-peer'){throw 'FIXTURE_PSK_IDENTITY_MISMATCH'}
$result=Invoke-Command -VMId $vm.Id -Credential $guest -ArgumentList $admin,$psk -ScriptBlock {
    param($credential,$fixturePsk)
    $ErrorActionPreference='Stop'
    if($env:COMPUTERNAME -cne 'KVP-S2S-WIN' -or (Get-CimInstance Win32_ComputerSystem).PartOfDomain -or -not (Confirm-SecureBootUEFI) -or @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count){throw 'GUEST_SCOPE_MISMATCH'}
    $guard=Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard
    if(2 -notin @($guard.SecurityServicesRunning)){throw 'HVCI_NOT_RUNNING'}
    $address=@(Get-NetIPAddress -AddressFamily IPv4 -IPAddress '10.245.30.1')
    if($address.Count -ne 1){throw 'PRIVATE_WAN_MISSING'}
    if(@(Get-NetUDPEndpoint|Where-Object LocalPort -in @(55424,55425)).Count){throw 'LAB_PORTS_IN_USE'}
    $iface=Get-NetAdapter -InterfaceIndex $address[0].InterfaceIndex
    $origin='http://127.0.0.1:19149';$headers=@{Origin=$origin;'X-Change-Reason'='Creation fixture IKEv1 avec ports locaux de laboratoire'}
    $body=@{username=$credential.UserName;password=$credential.GetNetworkCredential().Password}|ConvertTo-Json -Compress
    try {$login=Invoke-RestMethod -Uri "$origin/api/v1/admin/login" -Method Post -Headers $headers -ContentType 'application/json' -Body $body -SessionVariable labSession -TimeoutSec 10} finally {$body=$null}
    if(-not $login.authenticated){throw 'ADMIN_LOGIN_FAILED'}
    try {
        $drafts=Invoke-RestMethod -Uri "$origin/api/v1/site-to-site?organizationId=ipsec-lab" -Headers $headers -WebSession $labSession -TimeoutSec 10
        $old=@($drafts.tunnels|Where-Object {$_.configuration.tunnel_id -ceq 'ipsec-lab-tunnel'})
        if($drafts.revision -ne 1 -or @($drafts.tunnels).Count -ne 1 -or $old.Count -ne 1 -or $old[0].configurationSha256 -cne '282846d66b3fcacd3c54d4f3c520f19297e814b80c7a967787e328a62cd606fb'){throw 'DRAFT_BASELINE_MISMATCH'}
        $config=@{tunnel_id='ipsec-lab-port-tunnel';local_address='10.245.30.1';wan_interface=$iface.Name;remote_endpoint='10.245.30.2';local_ike_port=55424;local_natt_port=55425;request_id_base=4300;ike_version='ikev1';authentication=@{type='pre_shared_key';credential='ipsec-lab-port-key'};network=@{mode='policy_based'};local_subnets=@('10.245.31.0/24');remote_subnets=@('10.245.32.0/24');profile=@{mode='auto'};mtu=$null;mss=$null}
        $secret=$fixturePsk.GetNetworkCredential().Password
        try {
            $payload=@{organizationId='ipsec-lab';revision=1;label='Isolated IKEv1 port fixture';configuration=$config;preSharedKey=$secret}|ConvertTo-Json -Depth 20 -Compress
            try {$saved=Invoke-RestMethod -Uri "$origin/api/v1/site-to-site" -Method Put -Headers $headers -WebSession $labSession -ContentType 'application/json' -Body $payload -TimeoutSec 45}
            catch {
                $status=0;$code='unavailable'
                if($null -ne $_.Exception.Response){$status=[int]$_.Exception.Response.StatusCode}
                if($_.ErrorDetails.Message){try {$parsed=$_.ErrorDetails.Message|ConvertFrom-Json;if($parsed.error -match '^[a-z0-9_-]{1,120}$'){$code=$parsed.error}} catch {}}
                throw "DRAFT_REFUSED_HTTP_${status}_$code"
            }
        } finally {$payload=$null;$secret=$null}
        $new=@($saved.tunnels|Where-Object {$_.configuration.tunnel_id -ceq 'ipsec-lab-port-tunnel'});$oldAfter=@($saved.tunnels|Where-Object {$_.configuration.tunnel_id -ceq 'ipsec-lab-tunnel'})
        if($saved.revision -ne 2 -or @($saved.tunnels).Count -ne 2 -or $new.Count -ne 1 -or -not $new[0].hasPreSharedKey -or $oldAfter.Count -ne 1 -or $oldAfter[0].configurationSha256 -cne $old[0].configurationSha256){throw 'DRAFT_NOT_CONFIRMED'}
        [pscustomobject]@{authenticated=$true;organization='ipsec-lab';tunnelId='ipsec-lab-port-tunnel';revision=$saved.revision;configurationSha256=$new[0].configurationSha256;hasPreSharedKey=$true;previousDraftSha256=$oldAfter[0].configurationSha256;localIkePort=55424;localNatTPort=55425;utc=[datetime]::UtcNow.ToString('o')}
    } finally {try {Invoke-RestMethod -Uri "$origin/api/v1/admin/logout" -Method Post -Headers $headers -WebSession $labSession -TimeoutSec 10|Out-Null} catch {}}
}
$result|ConvertTo-Json -Depth 4|Set-Content -LiteralPath $out -Encoding UTF8
