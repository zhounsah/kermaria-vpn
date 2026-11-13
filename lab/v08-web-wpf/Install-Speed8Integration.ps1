[CmdletBinding()]
param([Parameter(Mandatory)][string]$PayloadDirectory)
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -ne 'KVP-SPEED8-CLI' -or
    [guid](Get-CimInstance Win32_ComputerSystemProduct).UUID -ne [guid]'ad8b4d49-9fc3-420a-885f-636d2980675c') { throw 'SPEED8_CLIENT_REQUIRED' }
$payload = [IO.Path]::GetFullPath($PayloadDirectory)
if (!$payload.StartsWith('C:\LAB_ONLY\speed8-tunnel-20261112\v08-web-wpf-', [StringComparison]::OrdinalIgnoreCase)) { throw 'V08_PAYLOAD_REQUIRED' }
foreach ($name in @('Kermaria.Agent.exe','Kermaria.ServiceHost.exe','Kermaria.L3Active.Client.exe','WpfNativeProof.exe','source.json')) {
    if (!(Test-Path -LiteralPath (Join-Path $payload $name))) { throw "MISSING_$name" }
}
$source = Get-Content -LiteralPath (Join-Path $payload 'source.json') -Raw | ConvertFrom-Json
foreach ($file in $source.files) {
    $path = [IO.Path]::GetFullPath((Join-Path $payload $file.path))
    if (!$path.StartsWith($payload + '\', [StringComparison]::OrdinalIgnoreCase) -or
        (Get-FileHash -LiteralPath $path).Hash -ne $file.sha256) { throw 'SOURCE_MANIFEST_MISMATCH' }
}
$beforePath = Join-Path $payload 'services-before.json'
if (Test-Path -LiteralPath $beforePath) { throw 'PRESERVE_EXISTING_BASELINE' }
$names = @('KermariaVpnTunnel','KermariaVpnPolicy','KermariaVpnService','KermariaVpnTrayManager')
$before = @(Get-CimInstance Win32_Service | Where-Object Name -in $names | Select-Object Name,PathName,State,StartMode)
if (@($before | Where-Object Name -in 'KermariaVpnService','KermariaVpnTrayManager').Count) { throw 'PRESERVE_EXISTING_SUPERVISOR_OR_TRAY' }
if (@($before | Where-Object { $_.PathName -notlike '*speed8-tunnel-20261112*' }).Count -or $before.Count -ne 2) { throw 'UNEXPECTED_SERVICE_OWNER' }
$before | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $beforePath -Encoding utf8
$manifest = Join-Path $payload 'installed-services.json'
$created = @()
try {
    Stop-Service KermariaVpnTunnel
    Stop-Service KermariaVpnPolicy
    foreach ($entry in @(
        @{Name='KermariaVpnTunnel';Exe='Kermaria.Agent.exe';Args='--service-tunnel'},
        @{Name='KermariaVpnPolicy';Exe='Kermaria.ServiceHost.exe';Args='--role policy'},
        @{Name='KermariaVpnService';Exe='Kermaria.ServiceHost.exe';Args='--role supervisor'},
        @{Name='KermariaVpnTrayManager';Exe='Kermaria.ServiceHost.exe';Args='--role tray'}
    )) {
        $binary = '"' + (Join-Path $payload $entry.Exe) + '" ' + $entry.Args
        if (Get-Service -Name $entry.Name -ErrorAction SilentlyContinue) {
            & sc.exe config $entry.Name binPath= $binary | Out-Null
            if ($LASTEXITCODE -ne 0) { throw 'SERVICE_UPDATE_FAILED' }
        } else {
            New-Service -Name $entry.Name -DisplayName ('Kermaria VPN Speed8 LAB_ONLY ' + $entry.Name) -BinaryPathName $binary -StartupType Automatic | Out-Null
            $created += $entry.Name
        }
        & sc.exe sidtype $entry.Name unrestricted | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'SERVICE_SID_FAILED' }
    }
    foreach ($name in @('KermariaVpnPolicy','KermariaVpnTunnel','KermariaVpnService','KermariaVpnTrayManager')) { Start-Service $name }
    $state = @(Get-CimInstance Win32_Service | Where-Object Name -in $names | Select-Object Name,PathName,State,StartMode,ProcessId)
    $state | ConvertTo-Json | Set-Content -LiteralPath $manifest -Encoding utf8
    $state
} catch {
    $original = $_
    foreach ($name in $names) { Stop-Service -Name $name -ErrorAction SilentlyContinue }
    foreach ($name in $created) { & sc.exe delete $name | Out-Null }
    foreach ($entry in $before) {
        & sc.exe config $entry.Name binPath= $entry.PathName | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'ROLLBACK_SERVICE_PATH_FAILED' }
        if ($entry.State -eq 'Running') { Start-Service $entry.Name }
    }
    throw $original
}
