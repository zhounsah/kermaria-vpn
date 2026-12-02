[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
if ($env:COMPUTERNAME -cne 'KERMARIA-SRV-01') { throw 'WRONG_HYPERV_HOST' }
$root='F:\KermariaVPN\VM\IPSEC-S2S-20261202'
$vm=Get-VM -Id '85e509cf-fc64-42de-92bd-f7aa3da20516'
if ($vm.Name -cne 'KVP-IPSEC-S2S-WINDOWS' -or $vm.State -ne 'Running') { throw 'VM_SCOPE_MISMATCH' }
$pki=Get-Content -LiteralPath (Join-Path $root 'windows-pki-observation.json') -Raw | ConvertFrom-Json
$verified=@($pki.steps|Where-Object step -ceq 'Verify')
if ($verified.Count -ne 1 -or $verified[0].http -ne 200 -or $verified[0].serverKeyExportPolicy -cne 'None' -or $verified[0].serverSha256 -notmatch '^[A-F0-9]{64}$') { throw 'PKI_UNCONFIRMED' }
$vault=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KermariaQualification-IPsec-S2S'
$guest=Import-Clixml -LiteralPath (Join-Path $vault 'Server.cred.xml');$admin=Import-Clixml -LiteralPath (Join-Path $vault 'ProductAdminObserved.cred.xml')
$result=Invoke-Command -VMId $vm.Id -Credential $guest -ArgumentList $admin,$verified[0].serverSha256 -ScriptBlock {
    param($credential,$pin)
    $ErrorActionPreference='Stop'
    if ($env:COMPUTERNAME -cne 'KVP-S2S-WIN' -or (Get-CimInstance Win32_ComputerSystem).PartOfDomain -or @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count) { throw 'GUEST_SCOPE_MISMATCH' }
    $origin='http://127.0.0.1:19149';$reason='Provisionnement moteur fixture IPsec isolee';$headers=@{Origin=$origin;'X-Change-Reason'=$reason}
    $body=@{username=$credential.UserName;password=$credential.GetNetworkCredential().Password}|ConvertTo-Json -Compress
    try { $login=Invoke-RestMethod -Uri "$origin/api/v1/admin/login" -Method Post -Headers $headers -ContentType 'application/json' -Body $body -SessionVariable labSession -TimeoutSec 10 } finally { $body=$null }
    if (-not $login.authenticated) { throw 'ADMIN_LOGIN_FAILED' }
    try {
        $configuration=Invoke-RestMethod -Uri "$origin/api/v1/configuration" -Headers $headers -WebSession $labSession -TimeoutSec 10
        if ($configuration.revision -ne 2 -or @($configuration.organizations).Count -ne 1 -or $configuration.organizations[0].id -cne 'ipsec-lab' -or @($configuration.hubs).Count -ne 1 -or $configuration.hubs[0].id -cne 'ipsec-lab-hub') { throw 'FIXTURE_CONFIGURATION_MISMATCH' }
        $cert=Invoke-RestMethod -Uri "$origin/api/v1/engine-setup/server-certificates/select" -Method Post -Headers $headers -WebSession $labSession -ContentType 'application/json' -Body (@{sha256=$pin.ToLowerInvariant()}|ConvertTo-Json -Compress) -TimeoutSec 30
        if (-not $cert.available -or -not $cert.certificatePath -or $cert.activated -ne $false) { throw 'CERTIFICATE_SELECTION_UNCONFIRMED' }
        $info=Invoke-RestMethod -Uri "$origin/api/v1/engine-setup/provision/info" -Headers $headers -WebSession $labSession -TimeoutSec 15
        if ($info.serviceInstalled -ne $false) { throw 'ENGINE_ALREADY_PRESENT_OR_UNKNOWN' }
        $guard=$headers+@{'If-Match'='2'}
        $request=@{operationId=[guid]::NewGuid().ToString();organizationId='ipsec-lab';bindAddress='10.245.30.1';port=443;allowedPeers=@('10.245.30.2');serverCertificatePath=$cert.certificatePath;authenticationType='directory_broker';managedProtection='initial_local';reason=$reason}
        $prepared=Invoke-RestMethod -Uri "$origin/api/v1/engine-setup/provision/prepare" -Method Post -Headers $guard -WebSession $labSession -ContentType 'application/json' -Body ($request|ConvertTo-Json -Depth 20 -Compress) -TimeoutSec 120
        if (-not $prepared.engineConfigPath -or $prepared.serviceInstalled -ne $false) { throw 'ENGINE_PREPARATION_UNCONFIRMED' }
        $install=@{engineConfigPath=$prepared.engineConfigPath;organizationId='ipsec-lab';reason=$reason;startImmediately=$true}
        $installed=Invoke-RestMethod -Uri "$origin/api/v1/engine-setup/provision/install" -Method Post -Headers $guard -WebSession $labSession -ContentType 'application/json' -Body ($install|ConvertTo-Json -Compress) -TimeoutSec 120
        $observed=Invoke-RestMethod -Uri "$origin/api/v1/engine-setup/provision/info" -Headers $headers -WebSession $labSession -TimeoutSec 20
        [pscustomobject]@{organization='ipsec-lab';serverSha256=$pin;installState=$installed.serviceState;engineVerified=$installed.engineVerified;serviceInstalled=$observed.serviceInstalled;serviceState=$observed.serviceState;utc=[datetime]::UtcNow.ToString('o')}
    } finally { try { Invoke-RestMethod -Uri "$origin/api/v1/admin/logout" -Method Post -Headers $headers -WebSession $labSession -TimeoutSec 10 | Out-Null } catch {} }
}
$result|ConvertTo-Json -Depth 4|Set-Content -LiteralPath (Join-Path $root 'windows-engine-fixture.json') -Encoding UTF8
