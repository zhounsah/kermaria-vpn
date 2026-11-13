param([Parameter(Mandatory=$true)][string]$OutputDirectory)
$ErrorActionPreference = 'Stop'
$root = (git -C $PSScriptRoot rev-parse --show-toplevel)
if ($LASTEXITCODE -ne 0) { throw 'Dépôt Git introuvable.' }
$commit = (git -C $root rev-parse HEAD)
if ($LASTEXITCODE -ne 0) { throw 'Commit introuvable.' }
if ((git -C $root status --porcelain -- windows/client windows/driver)) { throw 'Sources client/pilote modifiées : commit requis.' }
$out = [IO.Path]::GetFullPath($OutputDirectory)
if (Test-Path -LiteralPath $out) { throw 'Destination déjà présente.' }
if ($out.StartsWith(([IO.Path]::GetFullPath($root).TrimEnd('\') + '\'), [StringComparison]::OrdinalIgnoreCase)) { throw 'Destination dans le dépôt interdite.' }
New-Item -ItemType Directory -Path $out | Out-Null
foreach ($item in @(@('Kermaria.Agent/Kermaria.Agent.csproj','agent'), @('Kermaria.PilotCli.Lab/Kermaria.PilotCli.Lab.csproj','cli'))) {
    dotnet publish (Join-Path $PSScriptRoot $item[0]) -c Release -r win-x64 --self-contained true -o (Join-Path $out $item[1]) --nologo
    if ($LASTEXITCODE -ne 0) { throw "Publication échouée : $($item[0])" }
}
$files = @(Get-ChildItem -LiteralPath $out -Recurse -File | Sort-Object FullName | ForEach-Object {
    [ordered]@{ path = $_.FullName.Substring($out.Length + 1).Replace('\','/'); bytes = $_.Length; sha256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash }
})
$manifest = [ordered]@{ scope='LAB_ONLY'; installable=$false; source_commit=$commit; dotnet_sdk=(& dotnet --version); runtime='win-x64 self-contained'; files=$files }
$manifest | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $out 'manifest.json') -Encoding utf8
Write-Output "Paquet composants créé : $out ; commit $commit ; fichiers $($files.Count)"
