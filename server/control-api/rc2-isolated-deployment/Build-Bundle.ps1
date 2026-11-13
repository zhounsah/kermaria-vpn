[CmdletBinding()]
param([Parameter(Mandatory)][string]$Destination)
$ErrorActionPreference = 'Stop'
$destination = [IO.Path]::GetFullPath($Destination)
if (Test-Path -LiteralPath $destination) { throw 'La destination existe déjà.' }
$source = (Resolve-Path (Join-Path $PSScriptRoot '../../..')).Path
New-Item -ItemType Directory -Path $destination | Out-Null
$api = Join-Path $destination 'api'
& dotnet publish (Join-Path $source 'server/control-api/Kermaria.ControlApi/Kermaria.ControlApi.csproj') -c Release -r win-x64 --self-contained true -o $api
if ($LASTEXITCODE -ne 0) { throw 'Publication API échouée.' }
Push-Location (Join-Path $source 'server/web')
try { & npm run build; if ($LASTEXITCODE -ne 0) { throw 'Construction Web échouée.' } } finally { Pop-Location }
$web = Join-Path $api 'wwwroot'
if (Test-Path -LiteralPath $web) { throw 'wwwroot déjà présent : vérifier le contenu publié.' }
Copy-Item -LiteralPath (Join-Path $source 'server/web/dist') -Destination $web -Recurse
foreach ($name in @('Test-IsolatedServer.ps1','Install-IsolatedServer.ps1')) { Copy-Item -LiteralPath (Join-Path $PSScriptRoot $name) -Destination $destination }
$commit = (& git -C $source rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0 -or $commit -notmatch '^[a-f0-9]{40}$') { throw 'Commit Git indisponible.' }
$trackedChanges = @(& git -C $source status --porcelain --untracked-files=no)
if ($LASTEXITCODE -ne 0) { throw 'État des sources indisponible.' }
$files = @(Get-ChildItem -LiteralPath $destination -File -Recurse | Sort-Object FullName | ForEach-Object { [pscustomobject]@{path=$_.FullName.Substring($destination.Length + 1).Replace('\','/'); length=$_.Length; sha256=(Get-FileHash -Algorithm SHA256 -LiteralPath $_.FullName).Hash} })
[ordered]@{scope='LAB_ONLY';commit=$commit;worktreeMayContainChanges=($trackedChanges.Count -gt 0);files=$files} | ConvertTo-Json -Depth 6 | Set-Content -Encoding utf8 (Join-Path $destination 'manifest.json')
Write-Output "Bundle LAB_ONLY créé : $destination"
