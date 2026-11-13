$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
$script:ServiceName = 'KermariaVpnControlApiProdStandby'
$script:InstallRoot = Join-Path $env:ProgramFiles 'KermariaVPNProdStandby'
$script:DataRoot = Join-Path $env:ProgramData 'KermariaVPNProdStandby'
$script:ExePath = Join-Path $script:InstallRoot 'Kermaria.ControlApi.exe'
$script:ImagePath = '"' + $script:ExePath + '" --service-prod-standby'

function Assert-Administrator {
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Une session administrateur élevée est nécessaire.' }
}
function Assert-NoReparse([string] $Path) {
    $cursor = [IO.Path]::GetFullPath($Path)
    while ($cursor) {
        if (Test-Path -LiteralPath $cursor) {
            if ((Get-Item -LiteralPath $cursor -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Point de réanalyse interdit : $cursor" }
        }
        $parent = [IO.Path]::GetDirectoryName($cursor)
        if (-not $parent -or $parent -eq $cursor) { break }
        $cursor = $parent
    }
}
function Protect-Directory([string] $Path) {
    $acl = New-Object Security.AccessControl.DirectorySecurity
    $admins = New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')
    $system = New-Object Security.Principal.SecurityIdentifier('S-1-5-18')
    $acl.SetAccessRuleProtection($true, $false)
    $acl.SetOwner($admins)
    foreach ($sid in @($admins, $system)) {
        $rule = New-Object Security.AccessControl.FileSystemAccessRule($sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
        $acl.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $Path -AclObject $acl
}
function Assert-SafeRelativePath([string] $Path) {
    if ([string]::IsNullOrWhiteSpace($Path) -or $Path.Length -gt 240 -or $Path -match '[\\:]' -or $Path.StartsWith('/') -or $Path.EndsWith('/')) { throw 'Chemin du manifeste invalide.' }
    foreach ($part in $Path.Split('/')) {
        if ($part -in @('', '.', '..') -or $part -match '[<>:"|?*\x00-\x1f]' -or $part -match '[ .]$' -or $part -match '^(?i:con|prn|aux|nul|com[1-9]|lpt[1-9])(\..*)?$') { throw "Composant de chemin invalide : $part" }
    }
}
function Assert-NoChildrenReparse([string] $Path) {
    Assert-NoReparse $Path
    if (Get-ChildItem -LiteralPath $Path -Recurse -Force -Attributes ReparsePoint -ErrorAction Stop) { throw "Point de réanalyse dans $Path" }
}
function Remove-OwnedTree([string] $Path, [string] $Expected) {
    if ([IO.Path]::GetFullPath($Path) -ne [IO.Path]::GetFullPath($Expected)) { throw 'Racine de suppression inattendue.' }
    if (Test-Path -LiteralPath $Path) {
        Assert-NoChildrenReparse $Path
        Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction Stop
    }
}
function Assert-Package([string] $ZipPath, [string] $ManifestPath, [string] $ExpectedSha256) {
    if ($ExpectedSha256 -notmatch '^[a-fA-F0-9]{64}$') { throw 'Empreinte attendue invalide.' }
    Assert-NoReparse $ZipPath
    Assert-NoReparse $ManifestPath
    if ((Get-FileHash -LiteralPath $ZipPath -Algorithm SHA256).Hash -ne $ExpectedSha256) { throw 'Empreinte ZIP incorrecte.' }
    $manifest = Get-Content -LiteralPath $ManifestPath -Raw | ConvertFrom-Json
    if ($manifest.schema -ne 'kermaria-prod-standby-package-v1' -or $manifest.mode -ne 'PROD_STANDBY' -or
        $manifest.packageSha256 -ne $ExpectedSha256 -or $manifest.version -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$' -or
        $manifest.revision -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$') { throw 'Manifeste invalide.' }
    $files = @{}
    foreach ($entry in @($manifest.files)) {
        $path = [string]$entry.path
        Assert-SafeRelativePath $path
        if ($files.ContainsKey($path) -or $entry.sha256 -notmatch '^[a-fA-F0-9]{64}$' -or $entry.length -lt 0) { throw "Entrée de manifeste invalide : $path" }
        $files.Add($path, $entry)
    }
    if (-not $files.ContainsKey('Kermaria.ControlApi.exe') -or -not $files.ContainsKey('wwwroot-prod-standby/index.html') -or
        -not $files.ContainsKey('wwwroot-prod-standby/standby.js') -or -not $files.ContainsKey('wwwroot-prod-standby/standby.css')) { throw 'Composants requis absents.' }
    $zip = [IO.Compression.ZipFile]::OpenRead((Resolve-Path -LiteralPath $ZipPath).Path)
    try {
        $seen = @{}
        foreach ($entry in $zip.Entries) {
            $path = $entry.FullName
            Assert-SafeRelativePath $path
            if ($seen.ContainsKey($path) -or -not $files.ContainsKey($path)) { throw "Entrée ZIP inattendue ou dupliquée : $path" }
            $seen.Add($path, $true)
            if ($entry.Length -ne [long]$files[$path].length) { throw "Taille incorrecte : $path" }
            $stream = $entry.Open()
            $sha = [Security.Cryptography.SHA256]::Create()
            try { $hash = ([BitConverter]::ToString($sha.ComputeHash($stream))).Replace('-', '') }
            finally { $stream.Dispose(); $sha.Dispose() }
            if ($hash -ne $files[$path].sha256) { throw "Empreinte incorrecte : $path" }
        }
        if ($seen.Count -ne $files.Count) { throw 'Archive et manifeste ne correspondent pas.' }
    } finally { $zip.Dispose() }
    return $manifest
}
