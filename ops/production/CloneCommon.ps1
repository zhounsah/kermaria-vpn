Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Assert-CloneIdentity([string]$ExpectedName, [string]$ExpectedMachineGuid) {
    $computer = Get-CimInstance Win32_ComputerSystem
    $guid = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Cryptography').MachineGuid
    if ($env:COMPUTERNAME -cne $ExpectedName -or $ExpectedName -cnotmatch '^KVP-[A-Z0-9-]{3,50}$' -or
        $guid -ine $ExpectedMachineGuid -or $computer.PartOfDomain -or
        $ExpectedName -match 'SRV-2[45]') { throw 'Identité clone ou appartenance au domaine refusée.' }
    if (@(Get-NetRoute -ErrorAction Stop | Where-Object { $_.DestinationPrefix -in @('0.0.0.0/0','::/0') }).Count) {
        throw 'Route par défaut présente : isolation non démontrée.'
    }
}

function Get-FileManifest([string]$Directory) {
    $root = (Resolve-Path -LiteralPath $Directory).Path.TrimEnd('\')
    if ((Get-Item -LiteralPath $root -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Racine avec reparse point.' }
    $items = @(Get-ChildItem -LiteralPath $root -Recurse -Force)
    if (@($items | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint }).Count) { throw 'Reparse point interdit.' }
    $files = @($items | Where-Object { -not $_.PSIsContainer } | Sort-Object FullName)
    if (-not $files.Count) { throw 'Répertoire vide.' }
    return @($files | ForEach-Object { [ordered]@{ path = $_.FullName.Substring($root.Length + 1).Replace('\','/'); sha256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash; size = $_.Length } })
}

function Assert-Manifest([string]$Directory, [string]$ManifestPath, [string]$ExpectedManifestSha256) {
    if ($ExpectedManifestSha256 -notmatch '^[a-fA-F0-9]{64}$' -or (Get-FileHash -LiteralPath $ManifestPath -Algorithm SHA256).Hash -ine $ExpectedManifestSha256) { throw 'Empreinte du manifeste incorrecte.' }
    $expected = @(Get-Content -LiteralPath $ManifestPath -Raw | ConvertFrom-Json)
    $actual = @(Get-FileManifest $Directory)
    if ($expected.Count -ne $actual.Count) { throw 'Nombre de fichiers inattendu.' }
    for ($i=0; $i -lt $actual.Count; $i++) {
        if ($expected[$i].path -cne $actual[$i].path -or $expected[$i].sha256 -cne $actual[$i].sha256 -or [long]$expected[$i].size -ne $actual[$i].size) { throw 'Contenu du paquet différent du manifeste.' }
    }
    if (-not (Test-Path -LiteralPath (Join-Path $Directory 'Kermaria.ControlApi.exe') -PathType Leaf)) { throw 'Exécutable API absent.' }
}

function Get-SoftEtherSnapshot {
    @(Get-CimInstance Win32_Service | Where-Object { $_.Name -match 'softether|vpnserver|vpnbridge' -or $_.DisplayName -match 'SoftEther' } |
      Sort-Object Name | ForEach-Object { '{0}|{1}|{2}|{3}|{4}' -f $_.Name,$_.State,$_.StartMode,$_.StartName,$_.PathName })
}

function Assert-FreePorts([int]$AdminPort, [int]$MachinePort, [int]$AllowedPid) {
    $listeners = @(Get-NetTCPConnection -State Listen -ErrorAction Stop | Where-Object { $_.LocalPort -in @($AdminPort,$MachinePort) })
    foreach ($listener in $listeners) {
        if ($listener.LocalPort -ne $AdminPort -or $listener.LocalAddress -ne '127.0.0.1' -or $listener.OwningProcess -ne $AllowedPid) { throw "Conflit TCP sur le port $($listener.LocalPort)." }
    }
    if ($AllowedPid -ne 0 -and @($listeners | Where-Object { $_.LocalPort -eq $AdminPort }).Count -ne 1) { throw 'Listener administratif attendu absent ou ambigu.' }
}
