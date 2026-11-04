$ErrorActionPreference='Stop'
$publish=Join-Path $env:LOCALAPPDATA 'KermariaVPN\BuildRuns\mvp-pilot-20261104\wpf-publish'
$zip=Join-Path $env:LOCALAPPDATA 'KermariaVPN\BuildRuns\mvp-pilot-20261104\wpf-mvp-20261104-1615.zip'
if(Test-Path $zip){throw 'WPF archive already exists'}
$files=@(Get-ChildItem -LiteralPath $publish -File|Sort-Object Name|ForEach-Object {[pscustomobject]@{name=$_.Name;bytes=$_.Length;sha256=(Get-FileHash $_.FullName -Algorithm SHA256).Hash}})
if($files.Count -lt 100 -or @($files|Where-Object name -eq 'Kermaria.Client.exe').Count -ne 1){throw 'WPF publication incomplete'}
Compress-Archive -Path (Join-Path $publish '*') -DestinationPath $zip -CompressionLevel Optimal
$result=[pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');Archive=$zip;ArchiveHash=(Get-FileHash $zip -Algorithm SHA256).Hash;ArchiveBytes=(Get-Item $zip).Length;FileCount=$files.Count;ExeHash=(Get-FileHash (Join-Path $publish 'Kermaria.Client.exe') -Algorithm SHA256).Hash;Files=$files}
$result|ConvertTo-Json -Depth 5|Set-Content -LiteralPath (Join-Path $PSScriptRoot 'wpf-package-mvp.json') -Encoding utf8
$result|Select-Object Utc,ArchiveHash,ArchiveBytes,FileCount,ExeHash|ConvertTo-Json
