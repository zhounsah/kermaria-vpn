[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
if ($env:COMPUTERNAME -cne 'KERMARIA-SRV-01') { throw 'WRONG_HYPERV_HOST' }
$root='F:\KermariaVPN\VM\IPSEC-S2S-20261202'
$vm=Get-VM -Id '85e509cf-fc64-42de-92bd-f7aa3da20516'
if ($vm.Name -cne 'KVP-IPSEC-S2S-WINDOWS' -or $vm.State -ne 'Running') { throw 'VM_SCOPE_MISMATCH' }
if (-not (Test-Path -LiteralPath (Join-Path $root 'windows-product-fixture.json')) -or -not (Test-Path -LiteralPath (Join-Path $root 'private-fixture-network.json'))) { throw 'FIXTURE_PREREQUISITES_MISSING' }
$vault=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KermariaQualification-IPsec-S2S'
$guest=Import-Clixml -LiteralPath (Join-Path $vault 'Server.cred.xml')
$admin=Import-Clixml -LiteralPath (Join-Path $vault 'ProductAdminObserved.cred.xml')
$pskPath=Join-Path $vault 'SitePeerPsk.cred.xml'
if (Test-Path -LiteralPath $pskPath) { $psk=Import-Clixml -LiteralPath $pskPath }
else {
    $value=[Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
    try { $psk=[pscredential]::new('ipsec-lab-peer',(ConvertTo-SecureString $value -AsPlainText -Force)); $psk|Export-Clixml -LiteralPath $pskPath -NoClobber } finally { $value=$null }
}
if ($psk.UserName -cne 'ipsec-lab-peer') { throw 'FIXTURE_PSK_IDENTITY_MISMATCH' }
$result=Invoke-Command -VMId $vm.Id -Credential $guest -ArgumentList $admin,$psk -ScriptBlock {
    param($credential,$fixturePsk)
    $ErrorActionPreference='Stop'
    if ($env:COMPUTERNAME -cne 'KVP-S2S-WIN' -or (Get-CimInstance Win32_ComputerSystem).PartOfDomain -or @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count) { throw 'GUEST_SCOPE_MISMATCH' }
    $addr=@(Get-NetIPAddress -AddressFamily IPv4 -IPAddress '10.245.30.1')
    if ($addr.Count -ne 1) { throw 'PRIVATE_WAN_MISSING' }
    $iface=Get-NetAdapter -InterfaceIndex $addr[0].InterfaceIndex
    $origin='http://127.0.0.1:19149'; $headers=@{Origin=$origin;'X-Change-Reason'='Creation tunnel fixture IPsec isole'}
    $body=@{username=$credential.UserName;password=$credential.GetNetworkCredential().Password}|ConvertTo-Json -Compress
    try { $login=Invoke-RestMethod -Uri "$origin/api/v1/admin/login" -Method Post -Headers $headers -ContentType 'application/json' -Body $body -SessionVariable labSession -TimeoutSec 10 } finally { $body=$null }
    if (-not $login.authenticated) { throw 'ADMIN_LOGIN_FAILED' }
    try {
        $drafts=Invoke-RestMethod -Uri "$origin/api/v1/site-to-site?organizationId=ipsec-lab" -Headers $headers -WebSession $labSession -TimeoutSec 10
        if ($drafts.revision -ne 0 -or @($drafts.tunnels).Count -ne 0) { throw 'DRAFT_BASELINE_MISMATCH' }
        $configuration=@{tunnel_id='ipsec-lab-tunnel';local_address='10.245.30.1';wan_interface=$iface.Name;remote_endpoint='10.245.30.2';request_id_base=4200;ike_version='ikev1';authentication=@{type='pre_shared_key';credential='ipsec-lab-key'};network=@{mode='policy_based'};local_subnets=@('10.245.31.0/24');remote_subnets=@('10.245.32.0/24');profile=@{mode='auto'};mtu=$null;mss=$null}
        $secret=$fixturePsk.GetNetworkCredential().Password
        try {
            $payload=@{organizationId='ipsec-lab';revision=0;label='Isolated site-to-site fixture';configuration=$configuration;preSharedKey=$secret}|ConvertTo-Json -Depth 20 -Compress
            try { $saved=Invoke-RestMethod -Uri "$origin/api/v1/site-to-site" -Method Put -Headers $headers -WebSession $labSession -ContentType 'application/json' -Body $payload -TimeoutSec 45 }
            catch {
                $code='unavailable'; $status=0
                try { $status=[int]$_.Exception.Response.StatusCode; $reader=[IO.StreamReader]::new($_.Exception.Response.GetResponseStream()); try { $parsed=$reader.ReadToEnd()|ConvertFrom-Json; if ($parsed.error -match '^[a-z0-9_-]{1,120}$') { $code=$parsed.error } } finally { $reader.Dispose() } } catch {}
                throw "DRAFT_REFUSED_HTTP_${status}_$code"
            }
        } finally { $payload=$null; $secret=$null }
        if ($saved.revision -ne 1 -or @($saved.tunnels).Count -ne 1 -or -not $saved.tunnels[0].hasPreSharedKey -or $saved.tunnels[0].configuration.tunnel_id -cne 'ipsec-lab-tunnel') { throw 'DRAFT_NOT_CONFIRMED' }
        [pscustomobject]@{authenticated=$true;organization='ipsec-lab';tunnelId='ipsec-lab-tunnel';revision=$saved.revision;configurationSha256=$saved.tunnels[0].configurationSha256;hasPreSharedKey=$true;utc=[datetime]::UtcNow.ToString('o')}
    } finally { try { Invoke-RestMethod -Uri "$origin/api/v1/admin/logout" -Method Post -Headers $headers -WebSession $labSession -TimeoutSec 10 | Out-Null } catch {} }
}
$result | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $root 'windows-draft-fixture.json') -Encoding UTF8
