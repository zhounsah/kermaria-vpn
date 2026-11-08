param([Parameter(Mandatory)][string]$WixExe, [Parameter(Mandatory)][string]$OutputDirectory)
$ErrorActionPreference = 'Stop'
if (-not (Test-Path -LiteralPath $WixExe -PathType Leaf)) { throw 'Exécutable WiX introuvable' }
$output = [IO.Path]::GetFullPath($OutputDirectory)
New-Item -ItemType Directory -Force -Path $output | Out-Null
foreach ($scenario in @('3010', '1641')) {
    $target = Join-Path $output "reboot-$scenario.msi"
    if (Test-Path -LiteralPath $target) { throw "Refus de remplacer $target" }
    & $WixExe build (Join-Path $PSScriptRoot "reboot-$scenario.wxs") -arch x64 -o $target
    if ($LASTEXITCODE -ne 0) { throw "Échec WiX : $scenario ($LASTEXITCODE)" }
    Get-FileHash -Algorithm SHA256 -LiteralPath $target
}
