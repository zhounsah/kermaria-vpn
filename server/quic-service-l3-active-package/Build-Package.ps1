[CmdletBinding()]
param([Parameter(Mandatory)][string]$PublishDirectory, [Parameter(Mandatory)][string]$RelayExe, [Parameter(Mandatory)][string]$OutputDirectory)
$ErrorActionPreference = 'Stop'
if (Test-Path -LiteralPath $OutputDirectory) { throw 'Le dossier de destination existe déjà.' }
$wrapper = Join-Path $PublishDirectory 'Kermaria.QuicServiceL3Active.exe'
foreach ($file in @($wrapper, $RelayExe)) {
    if ((Get-AuthenticodeSignature -LiteralPath $file).Status -ne 'Valid') { throw "Signature non valide : $file" }
}
New-Item -ItemType Directory -Path $OutputDirectory | Out-Null
Get-ChildItem -LiteralPath $PublishDirectory -Force | Copy-Item -Destination $OutputDirectory -Recurse
Copy-Item -LiteralPath $RelayExe -Destination (Join-Path $OutputDirectory 'kvp-server-active.exe')
foreach ($name in @('Install.ps1','Uninstall.ps1','Admin.ps1')) { Copy-Item -LiteralPath (Join-Path $PSScriptRoot $name) -Destination $OutputDirectory }
$files = @(Get-ChildItem -LiteralPath $OutputDirectory -Recurse -File | Sort-Object FullName | ForEach-Object { [pscustomobject]@{ Path = $_.FullName.Substring($OutputDirectory.TrimEnd('\').Length + 1); SHA256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $_.FullName).Hash } })
$files | ConvertTo-Json -Depth 4 | Set-Content -Encoding utf8 (Join-Path $OutputDirectory 'manifest.json')
