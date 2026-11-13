param([Parameter(Mandatory)] [string] $CloneMarkerPath)

$ErrorActionPreference = 'Stop'
$marker = Get-Content -LiteralPath $CloneMarkerPath -Raw | ConvertFrom-Json
if ($env:COMPUTERNAME -ne 'KERMARIA-SRV-25' -or
    $marker.cloneVmId -ne 'f9361bd9-2e08-4f34-a573-7927442aeece' -or
    $marker.scope -ne 'LAB_ONLY') { throw 'Clone LAB_ONLY non vérifié.' }

$name = 'KermariaVpnControlApiLab'
$release = 'C:\LAB_ONLY\KermariaVPN\RC2Admin\releases\v2-02-8ab58dac\api'
$exe = Join-Path $release 'Kermaria.ControlApi.exe'
$expectedImage = '"' + $exe + '" --service-lab'
$configRoot = Join-Path $env:ProgramData 'KermariaVPN'
$audit = Join-Path $configRoot 'DEV\ControlApi\audit\api-audit.jsonl'
$service = Get-CimInstance Win32_Service -Filter "Name='$name'" -ErrorAction Stop
if ($null -eq $service -or $service.PathName -ne $expectedImage -or $service.StartName -ne 'LocalSystem') {
    throw 'Service SCM non possédé par ce déploiement.'
}
$auditLines = if (Test-Path -LiteralPath $audit) { @(Get-Content -LiteralPath $audit).Count } else { 0 }

if ($service.State -ne 'Stopped') {
    Stop-Service -Name $name -ErrorAction Stop
    (Get-Service -Name $name).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
}
if (Get-NetTCPConnection -State Listen -LocalPort 5088 -ErrorAction SilentlyContinue) {
    throw 'Écoute 5088 encore présente.'
}
$auditHash = if (Test-Path -LiteralPath $audit) { (Get-FileHash -LiteralPath $audit -Algorithm SHA256).Hash } else { $null }
$null = & sc.exe delete $name
if ($LASTEXITCODE -ne 0) { throw 'Suppression SCM échouée.' }
for ($i = 0; $i -lt 20 -and (Get-Service -Name $name -ErrorAction SilentlyContinue); $i++) {
    Start-Sleep -Milliseconds 500
}
if (Get-Service -Name $name -ErrorAction SilentlyContinue) { throw 'Service SCM encore présent.' }

function Remove-OwnedDirectory([string] $target, [string] $expected) {
    if (-not (Test-Path -LiteralPath $target)) { throw 'Répertoire à retirer absent.' }
    $resolved = (Resolve-Path -LiteralPath $target).Path
    if ($resolved -ne $expected -or (Get-Item -LiteralPath $target -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw 'Chemin de suppression inattendu.'
    }
    if (Get-ChildItem -LiteralPath $target -Recurse -Force -Attributes ReparsePoint -ErrorAction SilentlyContinue) {
        throw 'Point de réanalyse sous le chemin à retirer.'
    }
    Remove-Item -LiteralPath $target -Recurse -Force -ErrorAction Stop
}

Remove-OwnedDirectory $release 'C:\LAB_ONLY\KermariaVPN\RC2Admin\releases\v2-02-8ab58dac\api'
Remove-OwnedDirectory $configRoot (Join-Path $env:ProgramData 'KermariaVPN')
if ((Test-Path -LiteralPath $exe -PathType Leaf) -or
    (Get-Service -Name $name -ErrorAction SilentlyContinue) -or
    (Get-NetTCPConnection -State Listen -LocalPort 5088 -ErrorAction SilentlyContinue)) {
    throw 'Baseline service non restaurée.'
}
[pscustomobject]@{
    result = 'uninstalled'; serviceAbsent = $true; executableAbsent = $true
    configAbsent = (-not (Test-Path -LiteralPath $configRoot)); listenerAbsent = $true
    auditLinesBeforeRemoval = $auditLines; auditSha256BeforeRemoval = $auditHash
    mode = 'LAB_ONLY'
} | ConvertTo-Json -Compress
