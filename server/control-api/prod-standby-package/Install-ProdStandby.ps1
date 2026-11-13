param(
    [Parameter(Mandatory=$true)][string] $PackageZip,
    [Parameter(Mandatory=$true)][string] $ManifestPath,
    [Parameter(Mandatory=$true)][string] $ExpectedSha256
)
. (Join-Path $PSScriptRoot 'Common.ps1')
Assert-Administrator
$packageLock = $null; $manifestLock = $null
$madeInstall = $false; $madeData = $false; $madeService = $false
try {
    $packageLock = [IO.File]::Open((Resolve-Path -LiteralPath $PackageZip).Path, 'Open', 'Read', 'Read')
    $manifestLock = [IO.File]::Open((Resolve-Path -LiteralPath $ManifestPath).Path, 'Open', 'Read', 'Read')
    $manifest = Assert-Package $PackageZip $ManifestPath $ExpectedSha256
    Assert-NoReparse $script:InstallRoot
    Assert-NoReparse $script:DataRoot
    if ((Get-Service -Name $script:ServiceName -ErrorAction SilentlyContinue) -or
        (Test-Path -LiteralPath $script:InstallRoot) -or (Test-Path -LiteralPath $script:DataRoot)) { throw 'Service ou racine déjà présent : installation refusée.' }
    if (Get-NetTCPConnection -State Listen -LocalPort 5089 -ErrorAction SilentlyContinue) { throw 'Port 5089 déjà occupé.' }

    New-Item -ItemType Directory -Path $script:InstallRoot -ErrorAction Stop | Out-Null
    $madeInstall = $true
    Protect-Directory $script:InstallRoot
    [IO.Compression.ZipFile]::ExtractToDirectory((Resolve-Path -LiteralPath $PackageZip).Path, $script:InstallRoot)
    New-Item -ItemType Directory -Path $script:DataRoot -ErrorAction Stop | Out-Null
    $madeData = $true
    Protect-Directory $script:DataRoot
    $control = Join-Path $script:DataRoot 'ControlApi'
    $audit = Join-Path $control 'audit'
    New-Item -ItemType Directory -Path $control, $audit -ErrorAction Stop | Out-Null
    $config = [ordered]@{ schema='kermaria-prod-standby-v1'; mode='PROD_STANDBY'; port=5089; webOrigin='http://127.0.0.1:5089'; allowedAdminGroupSid='S-1-5-32-544'; enableVpn=$false; enableProviderActivation=$false; enableRouting=$false; enableMachineEndpoint=$false }
    [IO.File]::WriteAllText((Join-Path $control 'service.json'), ($config | ConvertTo-Json -Compress), (New-Object Text.UTF8Encoding($false)))
    [IO.File]::WriteAllText((Join-Path $audit 'api-audit.jsonl'), '', (New-Object Text.UTF8Encoding($false)))
    $owner = [ordered]@{ schema='kermaria-prod-standby-install-v1'; service=$script:ServiceName; image=$script:ImagePath; packageSha256=$ExpectedSha256.ToUpperInvariant(); executableSha256=(Get-FileHash -LiteralPath $script:ExePath -Algorithm SHA256).Hash; version=$manifest.version; revision=$manifest.revision }
    [IO.File]::WriteAllText((Join-Path $script:DataRoot 'install-owner.json'), ($owner | ConvertTo-Json -Compress), (New-Object Text.UTF8Encoding($false)))
    New-Service -Name $script:ServiceName -DisplayName 'Kermaria VPN Control API PROD_STANDBY' -BinaryPathName $script:ImagePath -StartupType Automatic -ErrorAction Stop | Out-Null
    $madeService = $true
    & sc.exe config $script:ServiceName start= delayed-auto | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Configuration du démarrage différé échouée.' }
    & sc.exe failure $script:ServiceName reset= 86400 actions= 'restart/60000/restart/60000/""/0' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Configuration du redémarrage borné échouée.' }
    Start-Service -Name $script:ServiceName -ErrorAction Stop
    (Get-Service -Name $script:ServiceName).WaitForStatus('Running', [TimeSpan]::FromSeconds(60))
    $svc = Get-CimInstance Win32_Service -Filter "Name='$($script:ServiceName)'"
    if ($svc.PathName -ne $script:ImagePath -or $svc.StartName -ne 'LocalSystem' -or $svc.State -ne 'Running' -or
        (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$($script:ServiceName)").DelayedAutoStart -ne 1) { throw 'Propriétés SCM inattendues.' }
    [pscustomobject]@{ result='installed'; service=$svc.Name; state=$svc.State; startName=$svc.StartName; processId=$svc.ProcessId; packageSha256=$ExpectedSha256.ToUpperInvariant(); mode='PROD_STANDBY' }
} catch {
    $cause = $_
    if ($madeService) {
        Stop-Service -Name $script:ServiceName -Force -ErrorAction SilentlyContinue
        & sc.exe delete $script:ServiceName | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Installation échouée et suppression SCM échouée : $cause" }
        for ($i=0; $i -lt 40 -and (Get-Service -Name $script:ServiceName -ErrorAction SilentlyContinue); $i++) { Start-Sleep -Milliseconds 500 }
        if (Get-Service -Name $script:ServiceName -ErrorAction SilentlyContinue) { throw "Installation échouée et service encore présent : $cause" }
    }
    if ($madeData) { Remove-OwnedTree $script:DataRoot $script:DataRoot }
    if ($madeInstall) { Remove-OwnedTree $script:InstallRoot $script:InstallRoot }
    throw $cause
} finally {
    if ($manifestLock) { $manifestLock.Dispose() }
    if ($packageLock) { $packageLock.Dispose() }
}
