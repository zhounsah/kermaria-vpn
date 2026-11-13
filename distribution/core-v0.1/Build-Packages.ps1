param([Parameter(Mandatory=$true)][string]$OutputDirectory)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Invoke-Checked([string]$Command, [string[]]$Arguments) {
    & $Command @Arguments
    if ($LASTEXITCODE -ne 0) { throw "Échec de $Command (code $LASTEXITCODE)." }
}
function Require-Command([string]$Name) {
    $result = Get-Command $Name -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $result) { throw "Outil absent : $Name" }
    return $result.Source
}
function Copy-Published([string]$Source, [string]$Destination, [string]$Kind) {
    if (-not (Test-Path -LiteralPath $Source -PathType Container)) { throw "Sortie absente : $Source" }
    New-Item -ItemType Directory -Path $Destination | Out-Null
    foreach ($file in Get-ChildItem -LiteralPath $Source -File -Recurse) {
        if ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Lien interdit dans une sortie.' }
        $relative = $file.FullName.Substring($Source.Length).TrimStart('\','/')
        $allow = if ($Kind -eq 'dotnet') {
            $relative -match '(?i)\.(exe|dll)$' -or $relative -match '(?i)\.(deps|runtimeconfig|staticwebassets\.endpoints)\.json$'
        } else { $relative -match '(?i)\.(html|js|css|svg|png|ico|woff2?)$' }
        if (-not $allow) { continue }
        $dest = Join-Path $Destination $relative
        $parent = Split-Path -Parent $dest
        if (-not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
        Copy-Item -LiteralPath $file.FullName -Destination $dest
    }
}
function Write-Manifest([string]$Directory, [string]$Kind, [string]$Commit, [hashtable]$Versions) {
    $files = @(Get-ChildItem -LiteralPath $Directory -Recurse -File | Sort-Object FullName | ForEach-Object {
        [ordered]@{ path = $_.FullName.Substring($Directory.Length).TrimStart('\','/').Replace('\','/'); sha256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant(); bytes = $_.Length }
    })
    $name = if ($Kind -eq 'serveur') { 'Kermaria-Core-Server-v0.1.0-rc.1' } else { 'Kermaria-Core-Client-Windows-v0.1.0-rc.1' }
    $manifest = [ordered]@{ schema = 1; product = 'Kermaria VPN Core V0.1'; version = 'v0.1.0-rc.1'; artifact_name = $name; scope = 'LAB_ONLY'; package = $Kind; source_commit = $Commit; installable = $false; driver_included = $false; tools = $Versions; files = $files }
    $json = $manifest | ConvertTo-Json -Depth 8
    [IO.File]::WriteAllText((Join-Path $Directory 'manifest.json'), $json + "`n", [Text.UTF8Encoding]::new($false))
}

$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../..')).Path
if (-not [IO.Path]::IsPathRooted($OutputDirectory)) { throw 'OutputDirectory doit être un chemin absolu.' }
$output = [IO.Path]::GetFullPath($OutputDirectory).TrimEnd('\','/')
if (Test-Path -LiteralPath $output) { throw 'La destination existe déjà : choisir un nouveau dossier.' }
$parent = Split-Path -Parent $output
if (-not (Test-Path -LiteralPath $parent -PathType Container)) { throw 'Le dossier parent de destination doit exister.' }
$parentResolved = (Resolve-Path -LiteralPath $parent).Path.TrimEnd('\','/')
$repoResolved = (Resolve-Path -LiteralPath $repo).Path.TrimEnd('\','/')
if (($parentResolved + '\').StartsWith($repoResolved + '\', [StringComparison]::OrdinalIgnoreCase)) { throw 'Destination interdite dans le dépôt.' }
$cursor = Get-Item -LiteralPath $parentResolved
while ($cursor) {
    if ($cursor.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Destination sous un lien ou point de jonction interdite.' }
    $cursor = $cursor.Parent
}
$git = Require-Command 'git.exe'
$dotnet = Require-Command 'dotnet.exe'
$node = Require-Command 'node.exe'
$npm = Require-Command 'npm.cmd'
$tar = Require-Command 'tar.exe'
$cargo = Get-Command 'cargo.exe' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $cargo) { $fallback = Join-Path $env:USERPROFILE '.cargo/bin/cargo.exe'; if (Test-Path -LiteralPath $fallback) { $cargo = Get-Command $fallback -CommandType Application } }
if (-not $cargo) { throw 'Outil absent : cargo.exe' }
$cargoPath = $cargo.Source
if (-not $cargoPath) { $cargoPath = $cargo.FullName }
$commit = (& $git -C $repo rev-parse --verify 'HEAD^{commit}').Trim()
if ($LASTEXITCODE -ne 0 -or $commit -notmatch '^[0-9a-f]{40}$') { throw 'Commit source invalide.' }
if (@(Get-ChildItem Env: | Where-Object { $_.Name -like 'VITE_*' }).Count -gt 0) { throw 'Variables VITE_* interdites pendant la construction Web.' }
$versions = @{ dotnet = (& $dotnet --version).Trim(); node = (& $node --version).Trim(); npm = (& $npm --version).Trim(); cargo = (& $cargoPath --version).Trim() }
if ([int]($versions.node -replace '^v(\d+).*','$1') -lt 24) { throw 'Node.js 24 ou supérieur requis.' }
if (-not ($versions.dotnet -match '^10\.')) { throw 'SDK .NET 10 requis.' }
New-Item -ItemType Directory -Path $output | Out-Null
$work = Join-Path $output 'work'
New-Item -ItemType Directory -Path $work | Out-Null
$archive = Join-Path $work 'source.tar'
Invoke-Checked $git @('-C', $repo, 'archive', '--format=tar', "--output=$archive", $commit)
$source = Join-Path $work 'source'
New-Item -ItemType Directory -Path $source | Out-Null
Invoke-Checked $tar @('-xf', $archive, '-C', $source)
$server = Join-Path $output 'Kermaria-Core-Server-v0.1.0-rc.1'
$client = Join-Path $output 'Kermaria-Core-Client-Windows-v0.1.0-rc.1'
New-Item -ItemType Directory -Path $server,$client | Out-Null
Push-Location $source
try {
    Invoke-Checked $cargoPath @('build','--locked','--release','-p','kvp-server','--bin','kvp-server-lab','--bin','kvp-crl-host-lab')
    $engine = Join-Path $source 'target/release/kvp-server-lab.exe'
    $crlHost = Join-Path $source 'target/release/kvp-crl-host-lab.exe'
    if (-not (Test-Path -LiteralPath $engine -PathType Leaf) -or -not (Test-Path -LiteralPath $crlHost -PathType Leaf)) { throw 'Binaires Rust Windows absents.' }
    New-Item -ItemType Directory -Path (Join-Path $server 'moteur') | Out-Null
    Copy-Item -LiteralPath $engine -Destination (Join-Path $server 'moteur/kvp-server-lab.exe')
    Copy-Item -LiteralPath $crlHost -Destination (Join-Path $server 'moteur/kvp-crl-host-lab.exe')
    New-Item -ItemType Directory -Path (Join-Path $server 'tools') | Out-Null
    Copy-Item -LiteralPath (Join-Path $source 'lab/core-v0.1/pki/run_encrypted_server.py') -Destination (Join-Path $server 'tools/run_encrypted_server.py')
    Copy-Item -LiteralPath (Join-Path $source 'lab/core-v0.1/pki/prepare_server_csr.py') -Destination (Join-Path $server 'tools/prepare_server_csr.py')
    foreach ($package in @($server,$client)) {
        $install = Join-Path $package 'install'
        New-Item -ItemType Directory -Path $install | Out-Null
        Copy-Item -LiteralPath (Join-Path $source 'distribution/core-v0.1/README.md') -Destination (Join-Path $package 'README.md')
        foreach ($scriptName in @('Install-Components.ps1','Uninstall-Components.ps1','Install-Common.ps1','Verify-Package.ps1')) {
            Copy-Item -LiteralPath (Join-Path $source "distribution/core-v0.1/$scriptName") -Destination (Join-Path $install $scriptName)
        }
    }
    foreach ($item in @(@('server/control-api/Kermaria.ControlApi/Kermaria.ControlApi.csproj','api',$server), @('windows/client/Kermaria.Agent/Kermaria.Agent.csproj','agent',$client), @('windows/client/Kermaria.Client/Kermaria.Client.csproj','wpf',$client), @('windows/client/Kermaria.PilotCli.Lab/Kermaria.PilotCli.Lab.csproj','cli',$client))) {
        $publish = Join-Path $work ("publish-" + $item[1])
        Invoke-Checked $dotnet @('publish', $item[0], '-c','Release','-r','win-x64','--self-contained','false','-o',$publish,'-p:DebugType=None','-p:DebugSymbols=false')
        Copy-Published $publish (Join-Path $item[2] $item[1]) 'dotnet'
    }
    Push-Location (Join-Path $source 'server/web')
    try { Invoke-Checked $npm @('ci','--no-audit','--no-fund'); Invoke-Checked $npm @('run','build') } finally { Pop-Location }
    Copy-Published (Join-Path $source 'server/web/dist') (Join-Path $server 'web') 'web'
    foreach ($required in @(@($server,'moteur/kvp-server-lab.exe'),@($server,'moteur/kvp-crl-host-lab.exe'),@($server,'tools/run_encrypted_server.py'),@($server,'tools/prepare_server_csr.py'),@($server,'api/Kermaria.ControlApi.exe'),@($server,'web/index.html'),@($client,'agent/Kermaria.Agent.exe'),@($client,'wpf/Kermaria.Client.exe'),@($client,'cli/Kermaria.PilotCli.Lab.exe'))) {
        if (-not (Test-Path -LiteralPath (Join-Path $required[0] $required[1]) -PathType Leaf)) { throw "Composant absent : $($required[1])" }
    }
    Write-Manifest $server 'serveur' $commit $versions
    Write-Manifest $client 'client' $commit $versions
    & (Join-Path $PSScriptRoot 'Verify-Package.ps1') -PackageDirectory $server
    & (Join-Path $PSScriptRoot 'Verify-Package.ps1') -PackageDirectory $client
    $release = [ordered]@{ schema=1; release='v0.1.0-rc.1'; scope='LAB_ONLY'; source_commit=$commit; installable=$false; server_manifest_sha256=(Get-FileHash -LiteralPath (Join-Path $server 'manifest.json') -Algorithm SHA256).Hash.ToLowerInvariant(); client_manifest_sha256=(Get-FileHash -LiteralPath (Join-Path $client 'manifest.json') -Algorithm SHA256).Hash.ToLowerInvariant() }
    [IO.File]::WriteAllText((Join-Path $output 'release-manifest.json'), (($release | ConvertTo-Json -Depth 4) + "`n"), [Text.UTF8Encoding]::new($false))
    & (Join-Path $PSScriptRoot 'Verify-Release.ps1') -ReleaseDirectory $output
} finally { Pop-Location }
Write-Host 'Paquets contrôlés. Le dossier work contient les fichiers intermédiaires ; ne pas le distribuer.'
