# Local, read-only observation. No remote calls, network probes, key access or file output.
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$now = [DateTimeOffset]::UtcNow
$result = [ordered]@{
    schema = 'kvp-ssl-tls-guest-preflight-v1'; observedUtc = $now.ToString('o')
    scope = 'local observation only; no end-to-end conclusion'; machine = $null
    certificates = @(); certificateObservation = 'unavailable'
    tcp = @(); udp = @(); endpointObservation = 'unavailable'
    crl = @{ freshness = 'unknown'; note = 'Historical status only; no fresh CRL validation performed.' }
    logs = @()
}
try {
    $system = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
    $product = Get-CimInstance Win32_ComputerSystemProduct -ErrorAction Stop
    $result.machine = @{ name = $env:COMPUTERNAME; uuid = $product.UUID; manufacturer = $system.Manufacturer; model = $system.Model; domainJoined = $system.PartOfDomain }
} catch { $result.machine = @{ observation = 'unavailable' } }
try {
    $result.certificates = @(Get-ChildItem Cert:\LocalMachine\My -ErrorAction Stop | Where-Object { $_.Subject -like 'CN=KVP-*lab.home.bzh' } | ForEach-Object {
        $sha = [Security.Cryptography.SHA256]::Create()
        try { $fingerprint = [BitConverter]::ToString($sha.ComputeHash($_.RawData)).Replace('-', '') } finally { $sha.Dispose() }
        $eku = @($_.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.37' } | ForEach-Object { $_.EnhancedKeyUsages | ForEach-Object { $_.Value } })
        [pscustomobject]@{ subject = $_.Subject; issuer = $_.Issuer; sha256 = $fingerprint; notBeforeUtc = $_.NotBefore.ToUniversalTime().ToString('o'); notAfterUtc = $_.NotAfter.ToUniversalTime().ToString('o'); ekuOids = $eku }
    })
    $result.certificateObservation = 'complete_for_subject_filter'
} catch { $result.certificateObservation = 'unavailable_or_partial' }
try {
    $processes = @{}; Get-Process -ErrorAction Stop | ForEach-Object { $processes[[int]$_.Id] = $_.ProcessName }
    $result.tcp = @(Get-NetTCPConnection -ErrorAction Stop | Where-Object { $_.LocalPort -eq 443 -or $_.RemotePort -eq 443 -or $processes[[int]$_.OwningProcess] -match '^(kvp-server-lab|Speed8Peer|Kermaria)' } | ForEach-Object {
        [pscustomobject]@{ localAddress = $_.LocalAddress; localPort = $_.LocalPort; remoteAddress = $_.RemoteAddress; remotePort = $_.RemotePort; state = [string]$_.State; pid = $_.OwningProcess; process = $processes[[int]$_.OwningProcess] }
    })
    $result.udp = @(Get-NetUDPEndpoint -ErrorAction Stop | Where-Object { $_.LocalPort -eq 443 -or $processes[[int]$_.OwningProcess] -match '^(kvp-server-lab|Speed8Peer|Kermaria)' } | ForEach-Object {
        [pscustomobject]@{ localAddress = $_.LocalAddress; localPort = $_.LocalPort; pid = $_.OwningProcess; process = $processes[[int]$_.OwningProcess] }
    })
    $result.endpointObservation = 'complete_for_filter'
} catch { $result.endpointObservation = 'unavailable_or_partial' }
$statusPath = 'C:\ProgramData\KermariaVPN\LAB-MTLS-20261111\crl-sync-state\last-status.json'
try {
    if (Test-Path -LiteralPath $statusPath -PathType Leaf) {
        $status = Get-Content -LiteralPath $statusPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
        $stamp = [DateTimeOffset]::Parse([string]$status.stampUtc, [Globalization.CultureInfo]::InvariantCulture)
        $age = [math]::Round(($now - $stamp).TotalMinutes, 2)
        $result.crl = @{ freshness = 'unknown'; statusUtc = $stamp.ToUniversalTime().ToString('o'); statusAgeMinutes = $age; previousState = [string]$status.state; previousChainOnline = [bool]$status.chainOnline; note = 'Historical status only; CRL signature, NextUpdate and current revocation were not validated.' }
    }
} catch { $result.crl = @{ freshness = 'unknown'; note = 'Historical status unreadable; no fresh CRL validation performed.' } }
$logPaths = @('C:\LAB_ONLY\speed8-tunnel-20261112\rc1-rust-20261113-a1\engine-output.jsonl', 'C:\LAB_ONLY\speed8-tunnel-20261112\peer-output.jsonl')
foreach ($path in $logPaths) {
    $item = [ordered]@{ path = $path; observation = 'missing'; transportValues = @() }
    try {
        if (Test-Path -LiteralPath $path -PathType Leaf) {
            $file = Get-Item -LiteralPath $path -ErrorAction Stop
            $item.observation = 'last_200_lines_only'; $item['lastWriteUtc'] = $file.LastWriteTimeUtc.ToString('o')
            $values = foreach ($line in @(Get-Content -LiteralPath $path -Tail 200 -ErrorAction Stop)) {
                try { $entry = $line | ConvertFrom-Json -ErrorAction Stop; $prop = $entry.PSObject.Properties['transport']; if ($null -ne $prop -and $prop.Value -in @('tls_tcp', 'quic_udp')) { [string]$prop.Value } } catch { }
            }
            $item.transportValues = @($values | Select-Object -Unique)
        }
    } catch { $item.observation = 'unavailable_or_partial' }
    $result.logs += [pscustomobject]$item
}
$result | ConvertTo-Json -Depth 8
