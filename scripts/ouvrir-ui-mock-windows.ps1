[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$project = Join-Path $repo 'windows\client\Kermaria.Client\Kermaria.Client.csproj'
$output = Join-Path $env:LOCALAPPDATA ('KermariaVPN\UI-MOCK\Builds\' + (Get-Date -Format 'yyyyMMdd-HHmmss-fff'))
New-Item -ItemType Directory -Path $output -Force | Out-Null
$prior = [Environment]::GetEnvironmentVariable('KVPN_UI_MOCK','Process')
try {
    $env:KVPN_UI_MOCK = 'LAB_ONLY'
    & dotnet build $project -c Release -p:NuGetAudit=false ('-p:OutputPath=' + $output) -v minimal
    if ($LASTEXITCODE -ne 0) { throw 'Compilation WPF UI-MOCK en echec.' }
    $exe = Join-Path $output 'Kermaria.Client.exe'
    if (-not (Test-Path $exe)) { throw 'Executable de demonstration absent.' }
    Write-Host ('Lancement UI-MOCK : ' + $exe)
    & $exe
} finally {
    if ($null -eq $prior) { Remove-Item Env:\KVPN_UI_MOCK -ErrorAction SilentlyContinue }
    else { $env:KVPN_UI_MOCK = $prior }
}
