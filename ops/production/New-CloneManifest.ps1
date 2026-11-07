[CmdletBinding()]
param([Parameter(Mandatory)][string]$PackageDirectory, [Parameter(Mandatory)][string]$ManifestPath)
. "$PSScriptRoot\CloneCommon.ps1"
$root = (Resolve-Path -LiteralPath $PackageDirectory).Path.TrimEnd('\')
$destination = [IO.Path]::GetFullPath($ManifestPath)
if ($destination.StartsWith($root + '\', [StringComparison]::OrdinalIgnoreCase) -or (Test-Path -LiteralPath $destination)) { throw 'Manifeste existant ou situé dans le paquet.' }
$manifest = @(Get-FileManifest $root)
if (-not (Test-Path -LiteralPath (Join-Path $root 'Kermaria.ControlApi.exe') -PathType Leaf)) { throw 'Exécutable API absent.' }
[IO.File]::WriteAllText($destination, (ConvertTo-Json -InputObject $manifest -Depth 4), [Text.UTF8Encoding]::new($false))
Write-Output "SHA256 manifeste : $((Get-FileHash -LiteralPath $destination -Algorithm SHA256).Hash)"
