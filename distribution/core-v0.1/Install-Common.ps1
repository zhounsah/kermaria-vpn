Set-StrictMode -Version Latest

$script:LabServiceName = 'KermariaVpnLabAgent'
$script:LabRootName = 'Kermaria VPN LAB_ONLY'

function Assert-LabIdentity {
    param([string]$ExpectedName, [string]$ExpectedUuid, [string]$ActualName, [string]$ActualUuid, [string]$Manufacturer, [string]$Model)
    $parsedExpected = [guid]::Empty
    $parsedActual = [guid]::Empty
    if ($ExpectedName -notmatch '^KVP-[A-Za-z0-9-]{3,60}$' -or
        $ActualName -notmatch '^KVP-[A-Za-z0-9-]{3,60}$' -or
        $ActualName -cne $ExpectedName -or
        $ExpectedUuid -notmatch '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$' -or
        -not [guid]::TryParse($ExpectedUuid, [ref]$parsedExpected) -or
        -not [guid]::TryParse($ActualUuid, [ref]$parsedActual) -or
        $parsedExpected -eq [guid]::Empty -or $parsedExpected -ne $parsedActual -or
        $Manufacturer -cne 'Microsoft Corporation' -or $Model -cne 'Virtual Machine') {
        throw 'Identité de VM LAB_ONLY non vérifiée.'
    }
}

function Assert-LabHost {
    param([string]$ExpectedName, [string]$ExpectedUuid)
    if ($env:COMPUTERNAME -iin @('RDC-07','SRV-01','KERMARIA-SRV-01')) { throw 'Hôte interdit.' }
    if (-not [Environment]::Is64BitOperatingSystem -or -not [Environment]::Is64BitProcess) { throw 'Windows x64 et PowerShell x64 requis.' }
    $computer = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
    $product = Get-CimInstance Win32_ComputerSystemProduct -ErrorAction Stop
    Assert-LabIdentity $ExpectedName $ExpectedUuid $computer.Name $product.UUID $computer.Manufacturer $computer.Model
    if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Administrateur local requis.' }
}

function Assert-RuntimeList {
    param([string[]]$Lines, [ValidateSet('serveur','client')][string]$Role)
    $required = if ($Role -eq 'serveur') { @('Microsoft.NETCore.App','Microsoft.AspNetCore.App') } else { @('Microsoft.NETCore.App','Microsoft.WindowsDesktop.App') }
    foreach ($name in $required) {
        if (-not @($Lines | Where-Object { $_ -match ('^' + [regex]::Escape($name) + ' 10\.[0-9]+\.[0-9]+ \[') }).Count) { throw "Runtime .NET 10 absent : $name" }
    }
}

function Assert-Runtimes {
    param([string]$Role)
    $dotnet = Get-Command dotnet.exe -CommandType Application -ErrorAction Stop
    $lines = @(& $dotnet.Source --list-runtimes)
    if ($LASTEXITCODE -ne 0) { throw 'Inventaire .NET impossible.' }
    Assert-RuntimeList $lines $Role
}

function Assert-ClientDriverInventory {
    param([object[]]$Devices)
    $matching = @($Devices | Where-Object { @($_.HardwareIds) -icontains 'ROOT\KERMARIAVPNLAB' })
    if ($matching.Count -ne 1) { throw 'Un miniport Kermaria DATA_TRIAL unique est requis.' }
    $driver = $matching[0]
    if ($driver.Status -cne 'OK' -or $driver.DriverVersion -cne '0.0.1.4' -or
        [string]::IsNullOrWhiteSpace($driver.InstanceId)) {
        throw 'Miniport Kermaria DATA_TRIAL absent, arrêté ou de version incompatible.'
    }
}

function Assert-ClientDriver {
    Get-Command Get-PnpDevice,Get-PnpDeviceProperty -ErrorAction Stop | Out-Null
    $devices = @(Get-PnpDevice -Class Net -PresentOnly -ErrorAction Stop | ForEach-Object {
        $hardware = Get-PnpDeviceProperty -InstanceId $_.InstanceId -KeyName DEVPKEY_Device_HardwareIds -ErrorAction SilentlyContinue
        if ($null -eq $hardware -or @($hardware.Data) -inotcontains 'ROOT\KERMARIAVPNLAB') { return }
        $version = Get-PnpDeviceProperty -InstanceId $_.InstanceId -KeyName DEVPKEY_Device_DriverVersion -ErrorAction Stop
        [pscustomobject]@{ InstanceId=$_.InstanceId; Status=$_.Status; HardwareIds=@($hardware.Data); DriverVersion=[string]$version.Data }
    })
    Assert-ClientDriverInventory $devices
}

function Assert-Ports {
    param([int[]]$Ports)
    if ($Ports.Count -ne 2 -or $Ports[0] -eq $Ports[1]) { throw 'Deux ports distincts API et moteur requis.' }
    foreach ($port in $Ports) { if ($port -lt 1024 -or $port -gt 65535) { throw 'Port hors plage LAB_ONLY.' } }
    Get-Command Get-NetTCPConnection,Get-NetUDPEndpoint -ErrorAction Stop | Out-Null
    $tcp = @(Get-NetTCPConnection -ErrorAction Stop)
    $udp = @(Get-NetUDPEndpoint -ErrorAction Stop)
    foreach ($port in $Ports) {
        if (@($tcp | Where-Object LocalPort -EQ $port).Count -gt 0 -or
            @($udp | Where-Object LocalPort -EQ $port).Count -gt 0) { throw "Port occupé : $port" }
    }
}

function Assert-PathAncestors {
    param([string]$Path)
    $cursor = Get-Item -LiteralPath $Path -ErrorAction Stop
    while ($null -ne $cursor) {
        if ($cursor.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Lien ou jonction interdit sur le chemin cible.' }
        $cursor = $cursor.Parent
    }
}

function Get-InstallRoot {
    $programFiles = [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
    if ([string]::IsNullOrWhiteSpace($programFiles)) { throw 'Program Files introuvable.' }
    Assert-PathAncestors $programFiles
    return (Join-Path $programFiles $script:LabRootName)
}

function Assert-RootOwner {
    param([string]$Root, [string]$ExpectedUuid)
    Assert-PathAncestors $Root
    $marker = Join-Path $Root '.kvp-lab-root.json'
    if (-not (Test-Path -LiteralPath $marker -PathType Leaf)) { throw 'Racine non reconnue.' }
    if ((Get-Item -LiteralPath $marker).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Marqueur de racine lié interdit.' }
    $state = Get-Content -LiteralPath $marker -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($state.schema -ne 1 -or $state.scope -ne 'LAB_ONLY' -or $state.guest_uuid -ne $ExpectedUuid) { throw 'Racine associée à une autre installation.' }
    $owner = (Get-Acl -LiteralPath $Root).GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($owner -notin @('S-1-5-32-544','S-1-5-18')) { throw 'Propriétaire de racine inattendu.' }
    foreach ($rule in (Get-Acl -LiteralPath $Root).Access) {
        $sid = $rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
        if ($sid -in @('S-1-1-0','S-1-5-11','S-1-5-32-545') -and
            $rule.AccessControlType -eq 'Allow' -and
            (($rule.FileSystemRights -band [Security.AccessControl.FileSystemRights]::Write) -or
             ($rule.FileSystemRights -band [Security.AccessControl.FileSystemRights]::Delete))) {
            throw 'ACL de racine trop permissive.'
        }
    }
}

function Set-LabDirectoryAcl {
    param([string]$Directory)
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $acl.SetOwner((New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')))
    foreach ($sid in @('S-1-5-18','S-1-5-32-544')) {
        $identity = New-Object System.Security.Principal.SecurityIdentifier($sid)
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($identity,'FullControl','ContainerInherit,ObjectInherit','None','Allow')))
    }
    $users = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-545')
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($users,'ReadAndExecute','ContainerInherit,ObjectInherit','None','Allow')))
    Set-Acl -LiteralPath $Directory -AclObject $acl
}

function Assert-ManifestDigest {
    param([string]$PackageDirectory, [string]$ExpectedSha256, [string]$Role)
    if ($ExpectedSha256 -cnotmatch '^[0-9a-fA-F]{64}$') { throw 'Empreinte attendue invalide.' }
    $manifestPath = Join-Path $PackageDirectory 'manifest.json'
    $actual = (Get-FileHash -LiteralPath $manifestPath -Algorithm SHA256).Hash
    if ($actual -ine $ExpectedSha256) { throw 'Empreinte du manifeste différente.' }
    & (Join-Path $PSScriptRoot 'Verify-Package.ps1') -PackageDirectory $PackageDirectory | Out-Null
    $manifest = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($manifest.package -ne $Role) { throw 'Rôle du paquet incorrect.' }
    return $manifest
}

function Assert-ServiceOwnership {
    param($Service, [string]$ExpectedExe, [ValidateSet('--service-lab','--service-lab-pilot')][string]$ExpectedMode = '--service-lab')
    if ($null -eq $Service) { throw 'Service SCM absent.' }
    $expected = '"' + $ExpectedExe + '" ' + $ExpectedMode
    if ($Service.Name -ne $script:LabServiceName -or $Service.PathName -cne $expected -or
        $Service.StartName -notin @('LocalSystem','NT AUTHORITY\SYSTEM') -or $Service.ServiceType -ne 'Own Process') {
        throw 'Service SCM non reconnu ou appartenant à un autre logiciel.'
    }
}

function Get-InstalledServiceMode {
    param($State)
    $mode = $State.PSObject.Properties['service_mode']
    if ($State.schema -eq 1 -and $null -eq $mode) { return '--service-lab' }
    if ($State.schema -eq 2 -and $null -ne $mode -and $mode.Value -ceq '--service-lab-pilot') { return '--service-lab-pilot' }
    throw 'Mode SCM installé non reconnu.'
}

function Assert-InstalledFiles {
    param([string]$Directory, $State)
    Assert-PathAncestors $Directory
    $items = @(Get-ChildItem -LiteralPath $Directory -Force -Recurse)
    foreach ($item in $items) { if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Lien interdit dans les fichiers installés.' } }
    $known = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $knownDirectories = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    [void]$known.Add('install-state.json')
    foreach ($file in $State.files) {
        $relative = [string]$file.path
        if ($relative -notmatch '^[A-Za-z0-9_./-]+$' -or $relative -match '(^|/)\.\.?(/|$)' -or
            $file.sha256 -cnotmatch '^[0-9a-f]{64}$' -or -not $known.Add($relative)) { throw 'État installé invalide.' }
        $full = Join-Path $Directory $relative.Replace('/','\')
        $parts = $relative.Split('/')
        for ($i = 1; $i -lt $parts.Length; $i++) { [void]$knownDirectories.Add(($parts[0..($i-1)] -join '/')) }
        if (-not (Test-Path -LiteralPath $full -PathType Leaf) -or (Get-FileHash -LiteralPath $full -Algorithm SHA256).Hash -ine $file.sha256) { throw "Fichier installé modifié : $relative" }
    }
    foreach ($item in $items) {
        $relative = $item.FullName.Substring($Directory.Length).TrimStart('\','/').Replace('\','/')
        if ($item.PSIsContainer) {
            if (-not $knownDirectories.Contains($relative)) { throw "Dossier étranger dans la cible : $relative" }
        } else {
            if (-not $known.Contains($relative)) { throw "Fichier étranger dans la cible : $relative" }
        }
    }
}

function Assert-StateManifest {
    param($State, $Manifest, [string]$ManifestSha256, [string]$Role)
    if ($Manifest.scope -ne 'LAB_ONLY' -or $Manifest.package -ne $Role -or
        $State.role -ne $Role -or $State.source_commit -ne $Manifest.source_commit -or
        $State.manifest_sha256 -ine $ManifestSha256) { throw 'État installé sans provenance vérifiée.' }
    $expected = [Collections.Generic.Dictionary[string,string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($entry in $Manifest.files) {
        $key = [string]$entry.path
        if ($expected.ContainsKey($key)) { throw 'Doublon dans le manifeste.' }
        $expected.Add($key,([string]$entry.sha256).ToLowerInvariant())
    }
    $expected.Add('manifest.json',$ManifestSha256.ToLowerInvariant())
    if ($State.files.Count -ne $expected.Count) { throw 'Liste de fichiers installés différente du manifeste.' }
    foreach ($entry in $State.files) {
        $key = [string]$entry.path
        if (-not $expected.ContainsKey($key) -or $expected[$key] -cne [string]$entry.sha256) { throw 'Fichier étranger dans install-state.' }
        [void]$expected.Remove($key)
    }
    if ($expected.Count -ne 0) { throw 'Fichier du manifeste absent de install-state.' }
}

function Remove-OwnedTree {
    param([string]$Directory, [object[]]$Entries, [bool]$AllowMissing=$false)
    Assert-PathAncestors $Directory
    $items = @(Get-ChildItem -LiteralPath $Directory -Force -Recurse)
    foreach ($item in $items) { if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Lien interdit pendant le rollback.' } }
    $knownFiles = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $knownDirectories = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($entry in $Entries) {
        $relative = [string]$entry.path
        if ($relative -notmatch '^[A-Za-z0-9_./-]+$' -or $relative -match '(^|/)\.\.?(/|$)' -or
            $entry.sha256 -cnotmatch '^[0-9a-f]{64}$' -or -not $knownFiles.Add($relative)) { throw 'Liste de rollback invalide.' }
        $parts = $relative.Split('/')
        for ($i = 1; $i -lt $parts.Length; $i++) { [void]$knownDirectories.Add(($parts[0..($i-1)] -join '/')) }
        $full = Join-Path $Directory $relative.Replace('/','\')
        if (-not (Test-Path -LiteralPath $full -PathType Leaf)) {
            if (-not $AllowMissing) { throw "Fichier attendu absent : $relative" }
        } elseif ((Get-FileHash -LiteralPath $full -Algorithm SHA256).Hash -ine $entry.sha256) { throw "Fichier modifié : $relative" }
    }
    foreach ($item in $items) {
        $relative = $item.FullName.Substring($Directory.Length).TrimStart('\','/').Replace('\','/')
        if ($item.PSIsContainer) {
            if (-not $knownDirectories.Contains($relative)) { throw "Dossier étranger préservé : $relative" }
        } elseif (-not $knownFiles.Contains($relative)) { throw "Fichier étranger préservé : $relative" }
    }
    foreach ($entry in $Entries) {
        $full = Join-Path $Directory ([string]$entry.path).Replace('/','\')
        if (Test-Path -LiteralPath $full -PathType Leaf) {
            if ((Get-FileHash -LiteralPath $full -Algorithm SHA256).Hash -ine $entry.sha256) { throw "Fichier modifié pendant le rollback : $($entry.path)" }
            Remove-Item -LiteralPath $full -Force -ErrorAction Stop
        }
    }
    foreach ($relative in @($knownDirectories | Sort-Object { $_.Length } -Descending)) {
        $full = Join-Path $Directory $relative.Replace('/','\')
        if (Test-Path -LiteralPath $full -PathType Container) { [IO.Directory]::Delete($full, $false) }
    }
    [IO.Directory]::Delete($Directory, $false)
}
