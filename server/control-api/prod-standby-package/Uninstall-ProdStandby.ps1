param([Parameter(Mandatory=$true)][string] $AuditExportPath)
. (Join-Path $PSScriptRoot 'Common.ps1')
Assert-Administrator
Assert-NoChildrenReparse $script:InstallRoot
Assert-NoChildrenReparse $script:DataRoot
$ownerPath = Join-Path $script:DataRoot 'install-owner.json'
$auditPath = Join-Path $script:DataRoot 'ControlApi\audit\api-audit.jsonl'
if (-not (Test-Path -LiteralPath $ownerPath -PathType Leaf) -or -not (Test-Path -LiteralPath $auditPath -PathType Leaf) -or
    -not (Test-Path -LiteralPath $script:ExePath -PathType Leaf)) { throw 'Fichiers de propriété ou audit absents.' }
$owner = Get-Content -LiteralPath $ownerPath -Raw | ConvertFrom-Json
$svc = Get-CimInstance Win32_Service -Filter "Name='$($script:ServiceName)'"
if ($null -eq $svc -or $svc.PathName -cne $script:ImagePath -or $svc.StartName -ne 'LocalSystem' -or
    $owner.schema -ne 'kermaria-prod-standby-install-v1' -or $owner.service -cne $script:ServiceName -or
    $owner.image -cne $script:ImagePath -or $owner.packageSha256 -notmatch '^[A-F0-9]{64}$' -or
    $owner.executableSha256 -notmatch '^[A-F0-9]{64}$' -or (Get-FileHash -LiteralPath $script:ExePath -Algorithm SHA256).Hash -ne $owner.executableSha256) { throw 'Propriété du service non établie.' }
$export = [IO.Path]::GetFullPath($AuditExportPath)
foreach ($root in @($script:InstallRoot, $script:DataRoot)) {
    if ($export.Equals($root, [StringComparison]::OrdinalIgnoreCase) -or $export.StartsWith($root + '\', [StringComparison]::OrdinalIgnoreCase)) { throw 'Export d''audit situé dans une racine à supprimer.' }
}
Assert-NoReparse $export
if (Test-Path -LiteralPath $export) { throw 'L''export existe déjà.' }
if (-not (Test-Path -LiteralPath ([IO.Path]::GetDirectoryName($export)) -PathType Container)) { throw 'Répertoire d''export absent.' }
$wasRunning = $svc.State -eq 'Running'
try {
    if ($svc.State -ne 'Stopped') {
        Stop-Service -Name $script:ServiceName -ErrorAction Stop
        (Get-Service -Name $script:ServiceName).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(60))
    }
    $auditHash = (Get-FileHash -LiteralPath $auditPath -Algorithm SHA256).Hash
    $auditCount = @(Get-Content -LiteralPath $auditPath).Count
    Copy-Item -LiteralPath $auditPath -Destination $export -ErrorAction Stop
    if ((Get-FileHash -LiteralPath $export -Algorithm SHA256).Hash -ne $auditHash) { throw 'Export d''audit différent de l''original.' }
} catch {
    if ($wasRunning) { Start-Service -Name $script:ServiceName -ErrorAction SilentlyContinue }
    throw
}
& sc.exe delete $script:ServiceName | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Suppression SCM échouée ; fichiers conservés.' }
for ($i=0; $i -lt 40 -and (Get-Service -Name $script:ServiceName -ErrorAction SilentlyContinue); $i++) { Start-Sleep -Milliseconds 500 }
if (Get-Service -Name $script:ServiceName -ErrorAction SilentlyContinue) { throw 'Service marqué pour suppression, fichiers conservés.' }
Remove-OwnedTree $script:InstallRoot $script:InstallRoot
Remove-OwnedTree $script:DataRoot $script:DataRoot
[pscustomobject]@{ result='uninstalled'; service=$script:ServiceName; auditExport=$export; auditSha256=$auditHash; auditLines=$auditCount; packageSha256=$owner.packageSha256 }
