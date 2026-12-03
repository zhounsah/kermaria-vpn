[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$ExpectedMsiSha256,
    [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$ExpectedManagementServiceSha256,
    [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$ExpectedEngineServiceSha256,
    [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{40}$')][string]$ExpectedSignerThumbprint
)
$ErrorActionPreference='Stop'

# Only an unauthenticated GET is a rejection test. It does not exercise a
# signed-grant rejection or the activation endpoint.
function Get-ReadRefusalVerdict([int[]]$Statuses) {
    if ($Statuses.Count -ne 2) { return 'BLOCKED' }
    if (@($Statuses | Where-Object { $_ -eq 0 }).Count) { return 'BLOCKED' }
    if (@($Statuses | Where-Object { $_ -ne 401 }).Count) { return 'FAIL' }
    return 'PASS_UNAUTHENTICATED_READ_ONLY'
}

# Optional API fields must not turn a missing collection into one fake null row.
function Get-InventoryProjection($Authority,$Runtime) {
    $grantAvailable=$null -ne $Authority.latestPublication -and $Authority.latestPublication.policyAvailable -eq $true -and $null -ne $Authority.latestPublication.policy
    $grants=$null
    if ($grantAvailable) {
        $grants=@($Authority.latestPublication.policy.ipsecTunnels | Where-Object { $null -ne $_ } | ForEach-Object { [pscustomobject]@{tunnelId=$_.tunnelId;configurationSha256=$_.configurationSha256} })
    }
    $runtimeAvailable=$Runtime.available -eq $true -and $null -ne $Runtime.PSObject.Properties['tunnels'] -and $Runtime.tunnels -is [array]
    $tunnels=$null
    if ($runtimeAvailable) {
        $tunnels=@($Runtime.tunnels | Where-Object { $null -ne $_ } | ForEach-Object { [pscustomobject]@{tunnelId=$_.tunnelId;configurationSha256=$_.configurationSha256;state=$_.state} })
    }
    [pscustomobject]@{grantInventoryAvailable=$grantAvailable;grantInventory=$grants;runtimeInventoryAvailable=$runtimeAvailable;runtimeTunnels=$tunnels}
}

if ($env:COMPUTERNAME -cne 'KERMARIA-SRV-01') { throw 'WRONG_HYPERV_HOST' }
$root='F:\KermariaVPN\VM\IPSEC-S2S-20261202'
$vm=Get-VM -Id '85e509cf-fc64-42de-92bd-f7aa3da20516'
if ($vm.Name -cne 'KVP-IPSEC-S2S-WINDOWS' -or $vm.State -ne 'Running') { throw 'VM_SCOPE_MISMATCH' }
$adapters=@(Get-VMNetworkAdapter -VM $vm)
if ($adapters.Count -ne 2 -or @($adapters|Where-Object { $_.SwitchName -notin @('KVP-IPSEC-S2S-WAN','KVP-IPSEC-S2S-LAN-A') -or (Get-VMSwitch -Id $_.SwitchId).SwitchType -ne 'Private' }).Count -or @($adapters.SwitchName|Sort-Object -Unique).Count -ne 2) { throw 'NETWORK_SCOPE_MISMATCH' }
$fixture=Get-Content -Raw -LiteralPath (Join-Path $root 'windows-policy-fixture.json')|ConvertFrom-Json
if ($fixture.organization -cne 'ipsec-lab' -or $fixture.authorityId -cnotmatch '^[a-f0-9]{32}$') { throw 'AUTHORITY_FIXTURE_SCOPE_MISMATCH' }
$receipt=Get-Content -Raw -LiteralPath (Join-Path $root 'windows-msi-lab-1.0.60.json')|ConvertFrom-Json
if ($receipt.computer -cne 'KVP-S2S-WIN' -or $receipt.sha256 -ine $ExpectedMsiSha256 -or $receipt.signature -cne 'Valid' -or $receipt.exitCode -ne 0 -or @($receipt.after).Count -ne 1 -or $receipt.after[0].DisplayVersion -cne '1.0.60') { throw 'UPGRADE_RECEIPT_UNCONFIRMED' }
$vault=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KermariaQualification-IPsec-S2S'
$guest=Import-Clixml -LiteralPath (Join-Path $vault 'Server.cred.xml')
$admin=Import-Clixml -LiteralPath (Join-Path $vault 'ProductAdminObserved.cred.xml')
$verdictFunction=${function:Get-ReadRefusalVerdict}.ToString()
$inventoryFunction=${function:Get-InventoryProjection}.ToString()

$result=Invoke-Command -VMId $vm.Id -Credential $guest -ArgumentList $admin,$fixture.authorityId,$ExpectedManagementServiceSha256,$ExpectedEngineServiceSha256,$ExpectedSignerThumbprint,$verdictFunction,$inventoryFunction -ScriptBlock {
    param($credential,$authority,$managementHash,$engineHash,$signer,$verdictFunction,$inventoryFunction)
    $ErrorActionPreference='Stop'
    Set-Item -Path function:Get-ReadRefusalVerdict -Value ([scriptblock]::Create($verdictFunction))
    Set-Item -Path function:Get-InventoryProjection -Value ([scriptblock]::Create($inventoryFunction))
    if ($env:COMPUTERNAME -cne 'KVP-S2S-WIN' -or (Get-CimInstance Win32_ComputerSystem).PartOfDomain -or -not (Confirm-SecureBootUEFI) -or @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count) { throw 'GUEST_SCOPE_MISMATCH' }
    $guard=Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard
    if (2 -notin @($guard.SecurityServicesRunning)) { throw 'HVCI_NOT_RUNNING' }
    $marker='HKLM:\SOFTWARE\KermariaVPN\Lab'
    if (-not (Test-Path -LiteralPath $marker) -or (Get-ItemProperty -LiteralPath $marker -Name 'IpsecBenchId').IpsecBenchId -cne '85e509cf-fc64-42de-92bd-f7aa3da20516') { throw 'LAB_MARKER_MISMATCH' }
    $version=@(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue|Where-Object { $_.Publisher -eq 'Kermaria' -and $_.DisplayName -eq 'Kermaria VPN Server' }|Select-Object -ExpandProperty DisplayVersion)
    if ($version.Count -ne 1 -or $version[0] -cne '1.0.60') { throw 'CANDIDATE_VERSION_MISMATCH' }
    function ServiceIdentity([string]$name,[string]$expected,[bool]$required) {
        $service=Get-CimInstance Win32_Service -Filter ("Name='"+$name+"'")
        if ($null -eq $service) { throw 'SERVICE_MISSING' }
        if ($service.State -cne 'Running' -or $service.ProcessId -eq 0) {
            if ($required) { throw 'MANAGEMENT_SERVICE_NOT_RUNNING' }
            return [pscustomobject]@{name=$name;state=$service.State;identity='unavailable';pid=[int]$service.ProcessId}
        }
        $process=Get-CimInstance Win32_Process -Filter ("ProcessId="+[int]$service.ProcessId)
        if ($null -eq $process -or [string]::IsNullOrWhiteSpace($process.ExecutablePath)) { throw 'SERVICE_PROCESS_IDENTITY_UNAVAILABLE' }
        $path=$process.ExecutablePath
        $signature=Get-AuthenticodeSignature -LiteralPath $path
        if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ine $expected -or $signature.Status -ne 'Valid' -or $null -eq $signature.SignerCertificate -or $signature.SignerCertificate.Thumbprint -ine $signer) { throw 'SERVICE_PROCESS_PIN_MISMATCH' }
        $again=Get-CimInstance Win32_Service -Filter ("Name='"+$name+"'")
        $processAgain=Get-CimInstance Win32_Process -Filter ("ProcessId="+[int]$service.ProcessId)
        if ($null -eq $again -or $again.State -cne 'Running' -or $again.ProcessId -ne $service.ProcessId -or $null -eq $processAgain -or $processAgain.CreationDate -ne $process.CreationDate -or $processAgain.ExecutablePath -cne $path) { throw 'SERVICE_PROCESS_CHANGED' }
        return [pscustomobject]@{name=$name;state=$service.State;identity='hash_and_signature_match';pid=[int]$service.ProcessId;sha256=$expected.ToUpperInvariant()}
    }
    function AssertManagementListener([int]$expectedPid) {
        $listeners=@(Get-NetTCPConnection -LocalPort 19149 -State Listen -ErrorAction Stop)
        if ($listeners.Count -ne 1 -or $listeners[0].LocalAddress -cne '127.0.0.1' -or $listeners[0].OwningProcess -ne $expectedPid) { throw 'MANAGEMENT_LISTENER_OWNERSHIP_UNCONFIRMED' }
    }
    $management=ServiceIdentity 'KermariaVpnServerManagement' $managementHash $true
    AssertManagementListener $management.pid
    $engine=ServiceIdentity 'KermariaVpnServerEngine' $engineHash $false
    $ike=Get-CimInstance Win32_Service -Filter "Name='IKEEXT'"
    if ($null -eq $ike -or $ike.State -cne 'Running') { throw 'IKEEXT_NOT_RUNNING' }
    $siteBefore=@(Get-CimInstance Win32_Process|Where-Object Name -eq 'Kermaria.SiteIpsec.exe'|Select-Object -ExpandProperty ProcessId)
    $origin='http://127.0.0.1:19149'
    Add-Type -AssemblyName System.Net.Http
    $handler=[Net.Http.HttpClientHandler]::new();$handler.UseCookies=$false;$handler.UseProxy=$false;$handler.AllowAutoRedirect=$false
    $client=[Net.Http.HttpClient]::new($handler);$client.Timeout=[TimeSpan]::FromSeconds(10)
    try {
        $statuses=@(foreach($path in @('/api/v1/site-to-site?organizationId=ipsec-lab','/api/v1/site-to-site/runtime?organizationId=ipsec-lab')) {
            try { $response=$client.GetAsync($origin+$path).GetAwaiter().GetResult(); try { [int]$response.StatusCode } finally { $response.Dispose() } }
            catch { 0 }
        })
    } finally { $client.Dispose();$handler.Dispose() }
    $readVerdict=Get-ReadRefusalVerdict $statuses
    if ($readVerdict -cne 'PASS_UNAUTHENTICATED_READ_ONLY') {
        return [pscustomobject]@{version=$version[0];unauthenticatedReadVerdict=$readVerdict;httpStatuses=$statuses;policyApiRead='NOT_RUN';policyObservation='NOT_RUN';activationRefusal='NOT_RUN';management=$management;engine=$engine;ikeExt=$ike.State;siteProcessesBefore=$siteBefore;utc=[datetime]::UtcNow.ToString('o')}
    }
    AssertManagementListener $management.pid
    $headers=@{Origin=$origin};$body=@{username=$credential.UserName;password=$credential.GetNetworkCredential().Password}|ConvertTo-Json -Compress
    try { $login=Invoke-RestMethod -Uri "$origin/api/v1/admin/login" -Method Post -Headers $headers -ContentType 'application/json' -Body $body -SessionVariable labSession -TimeoutSec 10 } finally { $body=$null }
    if (-not $login.authenticated) { throw 'ADMIN_LOGIN_FAILED' }
    $logoutConfirmed=$false
    try {
        $state=Invoke-RestMethod -Uri "$origin/api/v1/policy-authoring/state" -Headers $headers -WebSession $labSession -TimeoutSec 60
        $authorities=@($state.authorities|Where-Object { $_.organizationId -ceq 'ipsec-lab' -and $_.authorityId -ceq $authority })
        if ($authorities.Count -ne 1) { throw 'AUTHORITY_SCOPE_MISMATCH' }
        $a=$authorities[0]
        $observation=Invoke-RestMethod -Uri "$origin/api/v1/policy-authoring/authorities/$authority/engine-policy" -Headers $headers -WebSession $labSession -TimeoutSec 30
        $recovery=Invoke-RestMethod -Uri "$origin/api/v1/engine-setup/policy/recovery" -Headers $headers -WebSession $labSession -TimeoutSec 15
        $runtime=Invoke-RestMethod -Uri "$origin/api/v1/site-to-site/runtime?organizationId=ipsec-lab" -Headers $headers -WebSession $labSession -TimeoutSec 20
        $inventory=Get-InventoryProjection $a $runtime
        $siteAfter=@(Get-CimInstance Win32_Process|Where-Object Name -eq 'Kermaria.SiteIpsec.exe'|Select-Object -ExpandProperty ProcessId)
        $afterManagement=ServiceIdentity 'KermariaVpnServerManagement' $managementHash $true
        AssertManagementListener $afterManagement.pid
        $afterEngine=ServiceIdentity 'KermariaVpnServerEngine' $engineHash $false
        $afterIke=Get-CimInstance Win32_Service -Filter "Name='IKEEXT'"
        $out=[ordered]@{version=$version[0];unauthenticatedReadVerdict=$readVerdict;httpStatuses=$statuses;activationRefusal='NOT_RUN';policyApiRead='OK';policyObservation=if($observation.observationAvailable -eq $true){'ENGINE_REPORTED'}else{'UNAVAILABLE'};authorityId=$authority;trustState=$a.trustState;enginePreparationReady=$a.enginePreparationReady;chainVerified=$a.independentTrust.chainVerified;trustExpired=$a.independentTrust.expired;matchesLatestPublication=$a.independentTrust.matchesLatestPublication;checkpointRevision=$a.independentTrust.checkpoint.revision;publicationRevision=$a.latestPublication.revision;publicationSha256=$a.latestPublication.policySha256;publicationExpiresAt=$a.latestPublication.expiresAt;grantInventoryAvailable=$inventory.grantInventoryAvailable;grantInventory=$inventory.grantInventory;engineObservationAvailable=$observation.observationAvailable;enginePolicyRevision=$observation.policyRevision;enginePolicySha256=$observation.policySha256;engineReportedState=$observation.engineState;applicationState=$observation.applicationState;manualReviewRequired=$recovery.manualReviewRequired;indexedPolicyChangePresent=($null -ne $recovery.indexedPolicyChange);runtimeAvailable=$runtime.available;runtimeEngineState=$runtime.engineState;runtimeError=$runtime.error;runtimeInventoryAvailable=$inventory.runtimeInventoryAvailable;runtimeTunnels=$inventory.runtimeTunnels;managementBefore=$management;managementAfter=$afterManagement;engineBefore=$engine;engineAfter=$afterEngine;ikeExtBefore=$ike.State;ikeExtAfter=$afterIke.State;siteProcessesBefore=$siteBefore;siteProcessesAfter=$siteAfter;utc=[datetime]::UtcNow.ToString('o')}
    } finally {
        try { $logout=Invoke-RestMethod -Uri "$origin/api/v1/admin/logout" -Method Post -Headers $headers -WebSession $labSession -TimeoutSec 10; $logoutConfirmed=$logout.authenticated -eq $false } catch { }
    }
    $out.logoutConfirmed=$logoutConfirmed
    [pscustomobject]$out
}
$result|ConvertTo-Json -Depth 8
if ($result.unauthenticatedReadVerdict -cne 'PASS_UNAUTHENTICATED_READ_ONLY' -or $result.policyApiRead -cne 'OK' -or -not $result.logoutConfirmed) { throw 'OBSERVATION_INCOMPLETE' }
