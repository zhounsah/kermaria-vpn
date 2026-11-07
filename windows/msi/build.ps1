param([Parameter(Mandatory)][string]$OutputDirectory, [Parameter(Mandatory)][string]$WixExe)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
if (@(& git -C $root status --porcelain).Count -ne 0 -or $LASTEXITCODE -ne 0) { throw 'Construire depuis un worktree propre.' }
$output = [IO.Path]::GetFullPath($OutputDirectory)
if (Test-Path $output) { throw 'Choisir un répertoire de build neuf.' }
New-Item -ItemType Directory -Path $output | Out-Null
function Publish([string]$project, [string]$destination) {
    & dotnet publish (Join-Path $root $project) -c Release -r win-x64 --self-contained true -o (Join-Path $output $destination)
    if ($LASTEXITCODE -ne 0) { throw "Publication échouée : $project" }
}
Publish 'windows/client/Kermaria.Agent/Kermaria.Agent.csproj' 'agent'
Publish 'windows/client/Kermaria.Client/Kermaria.Client.csproj' 'wpf'
Publish 'windows/client/Kermaria.PilotCli.Lab/Kermaria.PilotCli.Lab.csproj' 'cli'
& powershell -NoProfile -File (Join-Path $PSScriptRoot 'Test-SelfContainedPayload.ps1') -PayloadDirectory $output
if ($LASTEXITCODE -ne 0) { throw 'Vérification des runtimes embarqués échouée.' }
& dotnet publish (Join-Path $PSScriptRoot 'Preflight/Preflight.csproj') -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -o (Join-Path $output 'preflight')
if ($LASTEXITCODE -ne 0) { throw 'Publication du prévol échouée.' }
& python (Join-Path $PSScriptRoot 'payload.py') $output
if ($LASTEXITCODE -ne 0) { throw 'Génération de la charge utile échouée.' }
& $WixExe build (Join-Path $PSScriptRoot 'Package.wxs') (Join-Path $output 'Payload.wxs') -arch x64 -d "Preflight=$output\preflight\Preflight.exe" -d "AgentExe=$output\agent\Kermaria.Agent.exe" -o (Join-Path $output 'Kermaria-VPN-LAB-0.1.2.msi')
if ($LASTEXITCODE -ne 0) { throw 'Compilation WiX échouée.' }
$msi = Join-Path $output 'Kermaria-VPN-LAB-0.1.2.msi'
$components = foreach ($entry in @(@{ dir='agent'; name='Kermaria.Agent' }, @{ dir='cli'; name='Kermaria.PilotCli.Lab' }, @{ dir='wpf'; name='Kermaria.Client' })) {
    $dir = Join-Path $output $entry.dir
    $runtime = Get-Content -LiteralPath (Join-Path $dir ($entry.name + '.runtimeconfig.json')) -Raw | ConvertFrom-Json
    [ordered]@{ name = $entry.dir; executable = ($entry.name + '.exe'); executable_sha256 = (Get-FileHash -LiteralPath (Join-Path $dir ($entry.name + '.exe')) -Algorithm SHA256).Hash.ToLowerInvariant(); included_frameworks = @($runtime.runtimeOptions.includedFrameworks | Select-Object name,version) }
}
$manifest = [ordered]@{ schema = 1; scope = 'LAB_ONLY'; version = '0.1.2'; source_commit = (& git -C $root rev-parse HEAD); msi = [IO.Path]::GetFileName($msi); sha256 = (Get-FileHash $msi -Algorithm SHA256).Hash.ToLowerInvariant(); architecture = 'win-x64'; dotnet_runtime = 'self-contained'; components = @($components); updater_included = $false; signed = $false; driver_included = $false; native_lifecycle_tested = $false }
$manifest | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $output 'manifest.json') -Encoding utf8
