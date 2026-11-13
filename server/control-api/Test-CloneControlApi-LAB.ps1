param([Parameter(Mandatory)] [string] $CloneMarkerPath)

$ErrorActionPreference = 'Stop'
$marker = Get-Content -LiteralPath $CloneMarkerPath -Raw | ConvertFrom-Json
if ($env:COMPUTERNAME -ne 'KERMARIA-SRV-25' -or
    $marker.cloneVmId -ne 'f9361bd9-2e08-4f34-a573-7927442aeece' -or
    $marker.scope -ne 'LAB_ONLY') { throw 'Clone LAB_ONLY non vérifié.' }

$name = 'KermariaVpnControlApiLab'
$base = 'http://127.0.0.1:5088'
$configPath = Join-Path $env:ProgramData 'KermariaVPN\DEV\ControlApi\service.json'
$auditPath = Join-Path $env:ProgramData 'KermariaVPN\DEV\ControlApi\audit\api-audit.jsonl'
$config = Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json
if ($config.mode -ne 'LAB_ONLY' -or $config.port -ne 5088 -or
    $config.webOrigin -ne $base -or $config.machine -ne $null -or
    $config.enginePort -ne $null) { throw 'Configuration locale inattendue.' }

function Assert-Service {
    $service = Get-CimInstance Win32_Service -Filter "Name='$name'"
    $listeners = @(Get-NetTCPConnection -State Listen -LocalPort 5088 -ErrorAction Stop)
    if ($service.State -ne 'Running' -or $service.StartName -ne 'LocalSystem' -or
        $service.StartMode -ne 'Auto' -or
        (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$name").DelayedAutoStart -ne 1 -or
        $listeners.Count -ne 1 -or
        $listeners[0].LocalAddress -ne '127.0.0.1' -or
        $listeners[0].OwningProcess -ne $service.ProcessId) {
        throw 'Service ou écoute locale inattendue.'
    }
    return $service
}

$first = Assert-Service
$unauthorized = $null
try { Invoke-WebRequest -Uri "$base/api/v1/health" -UseBasicParsing | Out-Null }
catch { $unauthorized = [int]$_.Exception.Response.StatusCode }
if ($unauthorized -ne 401) { throw 'Accès API anonyme non refusé.' }

$headers = @{ Authorization = "Bearer $($config.adminToken)" }
$health = Invoke-RestMethod -Uri "$base/api/v1/health" -Headers $headers
if ($health.mode -ne 'LAB_ONLY' -or $health.apiState -ne 'available' -or
    $health.engineState -ne 'unavailable') { throw 'Santé API inattendue.' }
$capabilities = Invoke-RestMethod -Uri "$base/api/v1/capabilities" -Headers $headers
if ($capabilities.role -ne 'admin' -or $capabilities.engineReadConfigured -or
    $capabilities.engineControlConfigured) { throw 'Droits ou moteur inattendus.' }

$index = Invoke-WebRequest -Uri $base -UseBasicParsing
if ($index.StatusCode -ne 200 -or $index.Content -notmatch '/assets/') { throw 'Console Web absente.' }
$asset = [regex]::Match($index.Content, '(?:src|href)="(?<path>/assets/[^\"]+)"')
if (-not $asset.Success) { throw 'Asset Web absent.' }
$assetResponse = Invoke-WebRequest -Uri ($base + $asset.Groups['path'].Value) -UseBasicParsing
if ($assetResponse.StatusCode -ne 200 -or $assetResponse.RawContentLength -le 0) { throw 'Asset Web invalide.' }

$loginHeaders = @{ Authorization = "Bearer $($config.adminToken)"; Origin = $base; 'X-KVPN-Login' = '1' }
$login = Invoke-RestMethod -Uri "$base/api/v1/admin-session/login" -Method Post -Headers $loginHeaders -SessionVariable webSession
if ($login.mode -ne 'LAB_ONLY' -or -not $login.csrf -or -not $webSession.Cookies.GetCookies($base)['kvpn_admin_session']) {
    throw 'Connexion Web authentifiée invalide.'
}
$session = Invoke-RestMethod -Uri "$base/api/v1/admin-session" -WebSession $webSession
if ($session.mode -ne 'LAB_ONLY' -or $session.csrf -ne $login.csrf) { throw 'Session Web invalide.' }
Invoke-WebRequest -Uri "$base/api/v1/admin-session/logout" -Method Post -WebSession $webSession -Headers @{ Origin = $base; 'X-KVPN-CSRF' = $login.csrf } -UseBasicParsing | Out-Null

$audit = @(Get-Content -LiteralPath $auditPath | Where-Object { $_ })
if ($audit.Count -lt 5 -or -not ($audit | Where-Object { $_ -match 'admin.session.login' })) {
    throw 'Journal audit absent ou incomplet.'
}

Stop-Service -Name $name -ErrorAction Stop
(Get-Service -Name $name).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
if (Get-NetTCPConnection -State Listen -LocalPort 5088 -ErrorAction SilentlyContinue) {
    throw 'Écoute locale présente après arrêt.'
}
$auditHash = (Get-FileHash -LiteralPath $auditPath -Algorithm SHA256).Hash
Start-Service -Name $name -ErrorAction Stop
(Get-Service -Name $name).WaitForStatus('Running', [TimeSpan]::FromSeconds(30))
Start-Sleep -Seconds 3
$second = Assert-Service
$healthAfter = Invoke-RestMethod -Uri "$base/api/v1/health" -Headers $headers
if ($healthAfter.apiState -ne 'available') { throw 'API indisponible après redémarrage.' }

[pscustomobject]@{
    result = 'PASS_NATIVE_LAB_ONLY'; service = $name; startName = $second.StartName
    startMode = $second.StartMode; firstPid = $first.ProcessId; restartedPid = $second.ProcessId
    anonymousStatus = $unauthorized; apiState = $healthAfter.apiState
    engineState = $healthAfter.engineState; webStatus = $index.StatusCode
    assetStatus = $assetResponse.StatusCode; authenticatedSession = $true
    auditLines = $audit.Count; auditSha256AtStop = $auditHash
} | ConvertTo-Json -Compress
