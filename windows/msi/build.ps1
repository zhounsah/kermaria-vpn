param(
    [Parameter(Mandatory)][string]$OutputDirectory,
    [Parameter(Mandatory)][string]$WixExe,
    [string]$MsiVersion = '0.1.2'
)
$ErrorActionPreference = 'Stop'
$canonicalVersion = '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'
if ($MsiVersion -cnotmatch $canonicalVersion) { throw 'Version MSI MAJOR.MINOR.PATCH canonique requise.' }
$versionParts = $MsiVersion.Split('.')
$limits = @(255, 255, 65535)
for ($index = 0; $index -lt 3; $index++) {
    $number = 0
    if (-not [int]::TryParse($versionParts[$index], [ref]$number) -or $number -gt $limits[$index]) {
        throw 'Version MSI hors limites Windows Installer.'
    }
}
$root = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
if (@(& git -C $root status --porcelain).Count -ne 0 -or $LASTEXITCODE -ne 0) { throw 'Construire depuis un worktree propre.' }
$output = [IO.Path]::GetFullPath($OutputDirectory)
if (Test-Path $output) { throw 'Choisir un répertoire de build neuf.' }
$productVersion = 'v0.1.0-rc.2'
$msiVersion = $MsiVersion
$msiName = "Kermaria-VPN-LAB-$productVersion-MSI-$msiVersion.msi"
New-Item -ItemType Directory -Path $output | Out-Null
function Publish([string]$project, [string]$destination) {
    & dotnet publish (Join-Path $root $project) -c Release -r win-x64 --self-contained true -o (Join-Path $output $destination)
    if ($LASTEXITCODE -ne 0) { throw "Publication échouée : $project" }
}
Publish 'windows/client/Kermaria.Agent/Kermaria.Agent.csproj' 'agent'
Publish 'windows/client/Kermaria.Client/Kermaria.Client.csproj' 'wpf'
Publish 'windows/client/Kermaria.PilotCli.Lab/Kermaria.PilotCli.Lab.csproj' 'cli'
Publish 'windows/client/Kermaria.Update.Service/Kermaria.Update.Service.csproj' 'updater'
Publish 'windows/client/Kermaria.Update.ApplyLab/Kermaria.Update.ApplyLab.csproj' 'updater/ApplyLabHelper'
& powershell -NoProfile -File (Join-Path $root 'windows/client/Kermaria.Update.ApplyLab/New-HelperManifest.ps1') -PublishDirectory (Join-Path $output 'updater/ApplyLabHelper')
if ($LASTEXITCODE -ne 0) { throw 'Manifeste du helper échoué.' }
& powershell -NoProfile -File (Join-Path $PSScriptRoot 'Test-SelfContainedPayload.ps1') -PayloadDirectory $output
if ($LASTEXITCODE -ne 0) { throw 'Vérification des runtimes embarqués échouée.' }
& dotnet publish (Join-Path $PSScriptRoot 'Preflight/Preflight.csproj') -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -o (Join-Path $output 'preflight')
if ($LASTEXITCODE -ne 0) { throw 'Publication du prévol échouée.' }
& python (Join-Path $PSScriptRoot 'payload.py') $output
if ($LASTEXITCODE -ne 0) { throw 'Génération de la charge utile échouée.' }
& $WixExe build (Join-Path $PSScriptRoot 'Package.wxs') (Join-Path $output 'Payload.wxs') -ext WixToolset.Util.wixext -arch x64 -d "Preflight=$output\preflight\Preflight.exe" -d "AgentExe=$output\agent\Kermaria.Agent.exe" -d "UpdaterExe=$output\updater\Kermaria.Update.Service.exe" -d "MsiVersion=$msiVersion" -o (Join-Path $output $msiName)
if ($LASTEXITCODE -ne 0) { throw 'Compilation WiX échouée.' }
$msi = Join-Path $output $msiName
$installer = New-Object -ComObject WindowsInstaller.Installer
$db = $installer.OpenDatabase($msi, 0)
$view = $db.OpenView("SELECT ``Value`` FROM ``Property`` WHERE ``Property`` = 'ProductVersion'")
$view.Execute()
$row = $view.Fetch()
if ($null -eq $row -or $row.StringData(1) -ne $msiVersion) { throw 'ProductVersion MSI incohérent.' }
$view.Close()
$components = foreach ($entry in @(@{ dir='agent'; name='Kermaria.Agent' }, @{ dir='cli'; name='Kermaria.PilotCli.Lab' }, @{ dir='wpf'; name='Kermaria.Client' }, @{ dir='updater'; name='Kermaria.Update.Service' }, @{ dir='updater/ApplyLabHelper'; name='Kermaria.Update.ApplyLab' })) {
    $dir = Join-Path $output $entry.dir
    $runtime = Get-Content -LiteralPath (Join-Path $dir ($entry.name + '.runtimeconfig.json')) -Raw | ConvertFrom-Json
    [ordered]@{ name = $entry.dir; executable = ($entry.name + '.exe'); executable_sha256 = (Get-FileHash -LiteralPath (Join-Path $dir ($entry.name + '.exe')) -Algorithm SHA256).Hash.ToLowerInvariant(); included_frameworks = @($runtime.runtimeOptions.includedFrameworks | Select-Object name,version) }
}
$manifest = [ordered]@{ schema = 2; scope = 'LAB_ONLY'; product_version = $productVersion; msi_product_version = $msiVersion; status = 'candidate_unqualified'; source_commit = (& git -C $root rev-parse HEAD); msi = [IO.Path]::GetFileName($msi); sha256 = (Get-FileHash $msi -Algorithm SHA256).Hash.ToLowerInvariant(); architecture = 'win-x64'; dotnet_runtime = 'self-contained'; components = @($components); updater_included = $true; helper_manifest_sha256 = (Get-FileHash -LiteralPath (Join-Path $output 'updater/ApplyLabHelper/helper-manifest.json') -Algorithm SHA256).Hash.ToLowerInvariant(); signed = $false; driver_included = $false; native_lifecycle_tested = $false }
$manifest | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $output 'manifest.json') -Encoding utf8
