[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
if ($env:COMPUTERNAME -cne 'KERMARIA-SRV-01') { throw 'WRONG_HYPERV_HOST' }
$root='F:\KermariaVPN\VM\IPSEC-S2S-20261202'
$vm=Get-VM -Id '85e509cf-fc64-42de-92bd-f7aa3da20516'
if ($vm.Name -cne 'KVP-IPSEC-S2S-WINDOWS' -or $vm.State -ne 'Running') { throw 'VM_SCOPE_MISMATCH' }
$draft=Get-Content -LiteralPath (Join-Path $root 'windows-custom-port-draft-157.json') -Raw | ConvertFrom-Json
if ($draft.organization -cne 'ipsec-lab' -or $draft.tunnelId -cne 'ipsec-lab-port-tunnel' -or $draft.configurationSha256 -notmatch '^[a-f0-9]{64}$') { throw 'DRAFT_SCOPE_MISMATCH' }
$vault=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KermariaQualification-IPsec-S2S'
$guest=Import-Clixml -LiteralPath (Join-Path $vault 'Server.cred.xml');$admin=Import-Clixml -LiteralPath (Join-Path $vault 'ProductAdminObserved.cred.xml')
$result=Invoke-Command -VMId $vm.Id -Credential $guest -ArgumentList $admin,$draft.configurationSha256 -ScriptBlock {
    param($credential,$hash)
    $ErrorActionPreference='Stop'
    if ($env:COMPUTERNAME -cne 'KVP-S2S-WIN' -or (Get-CimInstance Win32_ComputerSystem).PartOfDomain -or @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count) { throw 'GUEST_SCOPE_MISMATCH' }
    $guard=Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard
    if(2 -notin @($guard.SecurityServicesRunning) -or -not (Confirm-SecureBootUEFI)){throw 'SECURITY_FEATURES_NOT_ACTIVE'}
    $version=@(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue|Where-Object {$_.Publisher -eq 'Kermaria' -and $_.DisplayName -eq 'Kermaria VPN Server'}|Select-Object -ExpandProperty DisplayVersion)
    if($version.Count -ne 1 -or $version[0] -cne '1.0.58'){throw 'CANDIDATE_VERSION_MISMATCH'}
    $origin='http://127.0.0.1:19149';$headers=@{Origin=$origin;'X-Change-Reason'='Test de refus fixture IPsec non autorisee'}
    $body=@{username=$credential.UserName;password=$credential.GetNetworkCredential().Password}|ConvertTo-Json -Compress
    try { $login=Invoke-RestMethod -Uri "$origin/api/v1/admin/login" -Method Post -Headers $headers -ContentType 'application/json' -Body $body -SessionVariable labSession -TimeoutSec 10 } finally { $body=$null }
    if (-not $login.authenticated) { throw 'ADMIN_LOGIN_FAILED' }
    try {
        $state=Invoke-RestMethod -Uri "$origin/api/v1/policy-authoring/state" -Headers $headers -WebSession $labSession -TimeoutSec 60
        $authority=@($state.authorities|Where-Object organizationId -ceq 'ipsec-lab')
        if($authority.Count -ne 1 -or $authority[0].latestPublication.revision -ne 2 -or -not $authority[0].independentTrust.expired -or -not $authority[0].independentTrust.chainVerified){throw 'EXPIRED_AUTHORITY_PRECONDITION_MISMATCH'}
        $status=0;$code='none';$payload=@{organizationId='ipsec-lab';configurationSha256=$hash}|ConvertTo-Json -Compress
        try { $null=Invoke-RestMethod -Uri "$origin/api/v1/site-to-site/runtime/ipsec-lab-port-tunnel/activate" -Method Post -Headers $headers -WebSession $labSession -ContentType 'application/json' -Body $payload -TimeoutSec 45; throw 'UNAUTHORIZED_ACTIVATION_ACCEPTED' }
        catch {
            if ($_.Exception.Message -eq 'UNAUTHORIZED_ACTIVATION_ACCEPTED') { throw }
            try { $status=[int]$_.Exception.Response.StatusCode; $reader=[IO.StreamReader]::new($_.Exception.Response.GetResponseStream()); try { $parsed=$reader.ReadToEnd()|ConvertFrom-Json; if ($parsed.error -match '^[a-z0-9_-]{1,120}$') { $code=$parsed.error } } finally { $reader.Dispose() } } catch {}
        }
        $site=@(Get-CimInstance Win32_Process | Where-Object Name -eq 'Kermaria.SiteIpsec.exe')
        $udp=@(Get-NetUDPEndpoint -ErrorAction SilentlyContinue | Where-Object LocalPort -in @(500,4500,55424,55425) | Select-Object LocalAddress,LocalPort,OwningProcess)
        [pscustomobject]@{httpStatus=$status;error=$code;siteProcesses=$site.Count;udpBindings=$udp;utc=[datetime]::UtcNow.ToString('o')}
    } finally { try { Invoke-RestMethod -Uri "$origin/api/v1/admin/logout" -Method Post -Headers $headers -WebSession $labSession -TimeoutSec 10 | Out-Null } catch {} }
}
$result|ConvertTo-Json -Depth 5|Set-Content -LiteralPath (Join-Path $root 'windows-custom-expired-refusal-158.json') -Encoding UTF8
if ($result.httpStatus -ne 409 -or $result.error -cne 'site_ipsec_policy_expired' -or $result.siteProcesses -ne 0) { throw 'EXPECTED_DENIAL_NOT_CONFIRMED' }
