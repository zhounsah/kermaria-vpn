param([Parameter(Mandatory = $true)][string]$FixtureDir)
$ErrorActionPreference = 'Stop'
throw 'LAB_ONLY : test moteur Windows indisponible avec la politique v2 ; le journal anti-rejeu Windows reste à implémenter et qualifier. Exécuter le scénario moteur/API sous Linux.'
$root = Split-Path -Parent $PSScriptRoot
$serverBin = Join-Path $root 'target/debug/kvp-server-lab.exe'
$probeBin = Join-Path $root 'target/debug/kvp-probe-lab.exe'
foreach ($path in @($serverBin, $probeBin, (Join-Path $FixtureDir 'policy.json'))) {
    if (-not (Test-Path -LiteralPath $path)) { throw "Fichier LAB_ONLY absent : $path" }
}

function Start-LabProcess([string]$exe, [string[]]$arguments, [hashtable]$variables, [bool]$inputEnabled) {
    $info = [System.Diagnostics.ProcessStartInfo]::new($exe)
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $info.RedirectStandardInput = $inputEnabled
    foreach ($argument in $arguments) { [void]$info.ArgumentList.Add($argument) }
    foreach ($name in $variables.Keys) { $info.Environment[$name] = [string]$variables[$name] }
    [System.Diagnostics.Process]::Start($info)
}

function Read-Line([System.Diagnostics.Process]$process) {
    $process.StandardOutput.ReadLineAsync().WaitAsync([TimeSpan]::FromSeconds(10)).GetAwaiter().GetResult()
}

function Read-Engine([System.Net.Http.HttpClient]$http) {
    $response = $http.GetAsync('/api/v1/engine/status').GetAwaiter().GetResult()
    if (-not $response.IsSuccessStatusCode) { throw "État moteur indisponible : $([int]$response.StatusCode)" }
    $response.Content.ReadAsStringAsync().GetAwaiter().GetResult() | ConvertFrom-Json
}

$engineToken = [Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
$adminToken = [Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
$auditorToken = [Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
$auditPath = Join-Path $env:TEMP ("kvp-admin-engine-{0}.jsonl" -f [guid]::NewGuid().ToString('N'))
$server = $null
$api = $null
$probe = $null
$http = $null
try {
    $server = Start-LabProcess $serverBin @(
        '127.0.0.1:0',
        (Join-Path $FixtureDir 'server.der'), (Join-Path $FixtureDir 'server-key.der'),
        (Join-Path $FixtureDir 'ca.der'), (Join-Path $FixtureDir 'policy.json'),
        (Join-Path $FixtureDir 'policy.sig'), (Join-Path $FixtureDir 'policy-public.bin')
    ) @{
        KVPN_LAB_ENGINE_TOKEN = $engineToken
        KVPN_LAB_ENGINE_ORGANIZATION = 'org-lab'
        KVPN_LAB_ENGINE_PORT = '5091'
        KVPN_LAB_POLICY_ORGANIZATION = 'org-lab'
        KVPN_LAB_POLICY_STATE = (Join-Path $FixtureDir 'policy-revisions.log')
    } $false
    $ready = Read-Line $server
    $status = Read-Line $server
    if (-not $ready.StartsWith('LAB_ONLY READY 127.0.0.1:') -or $status -ne 'LAB_ONLY STATUS 127.0.0.1:5091') {
        throw 'Démarrage du moteur ou du statut inattendu'
    }
    $quicAddress = $ready.Substring('LAB_ONLY READY '.Length)
    $api = Start-LabProcess (Join-Path $env:ProgramFiles 'dotnet/dotnet.exe') @(
        'run', '--project', (Join-Path $root 'server/control-api/Kermaria.ControlApi'), '--no-launch-profile'
    ) @{
        KVPN_LAB_ADMIN_TOKEN = $adminToken
        KVPN_LAB_AUDITOR_TOKEN = $auditorToken
        KVPN_LAB_ORGANIZATION = 'org-lab'
        KVPN_LAB_AUDIT_PATH = $auditPath
        KVPN_LAB_PORT = '5089'
        KVPN_LAB_ENGINE_TOKEN = $engineToken
        KVPN_LAB_ENGINE_PORT = '5091'
        'Logging__LogLevel__Default' = 'Warning'
    } $false
    $http = [System.Net.Http.HttpClient]::new()
    $http.BaseAddress = [Uri]'http://127.0.0.1:5089'
    $http.DefaultRequestHeaders.Authorization = [System.Net.Http.Headers.AuthenticationHeaderValue]::new('Bearer', $adminToken)
    $deadline = [DateTime]::UtcNow.AddSeconds(15)
    do {
        try { $snapshot = Read-Engine $http; break }
        catch {
            if ($api.HasExited -or [DateTime]::UtcNow -ge $deadline) { throw }
            Start-Sleep -Milliseconds 100
        }
    } while ($true)
    if ($snapshot.engineState -ne 'available' -or $snapshot.organization -ne 'org-lab' -or
        $snapshot.hubs[0].id -ne 'l2' -or @($snapshot.sessions).Count -ne 0) {
        throw 'État initial réel invalide'
    }
    $probe = Start-LabProcess $probeBin @(
        $quicAddress, 'localhost', (Join-Path $FixtureDir 'ca.der'),
        (Join-Path $FixtureDir 'client-a.der'), (Join-Path $FixtureDir 'client-a-key.der'),
        'org-lab', 'l2'
    ) @{} $true
    if ((Read-Line $probe) -ne 'LAB_ONLY CONNECTED') { throw 'Client non admis' }
    $deadline = [DateTime]::UtcNow.AddSeconds(5)
    do {
        $snapshot = Read-Engine $http
        if (@($snapshot.sessions).Count -eq 1) { break }
        if ([DateTime]::UtcNow -ge $deadline) { throw 'Session réelle non observée' }
        Start-Sleep -Milliseconds 50
    } while ($true)
    if ($snapshot.sessions[0].portId -ne 1 -or $snapshot.sessions[0].state -ne 'connected') {
        throw 'Port observé incorrect'
    }
    $probe.StandardInput.WriteLine('CLOSE')
    $probe.StandardInput.Flush()
    if ((Read-Line $probe) -ne 'CLOSED') { throw 'Fermeture client non confirmée' }
    $deadline = [DateTime]::UtcNow.AddSeconds(5)
    do {
        $snapshot = Read-Engine $http
        if (@($snapshot.sessions).Count -eq 0) { break }
        if ([DateTime]::UtcNow -ge $deadline) { throw 'Déconnexion non observée' }
        Start-Sleep -Milliseconds 50
    } while ($true)
    Write-Output 'LAB_ONLY : API réelle observe moteur disponible, session connectée puis déconnectée.'
} finally {
    if ($http) { $http.Dispose() }
    foreach ($process in @($probe, $api, $server)) {
        if ($process -and -not $process.HasExited) { $process.Kill(); $process.WaitForExit(5000) | Out-Null }
        if ($process) { $process.Dispose() }
    }
}
