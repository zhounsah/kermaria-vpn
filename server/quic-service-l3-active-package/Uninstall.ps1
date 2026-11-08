[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$name = 'KermariaVpnQuicL3Active'
$service = Get-Service -Name $name -ErrorAction SilentlyContinue
if ($service) {
    if ($service.Status -ne 'Stopped') { Stop-Service -Name $name; $service.WaitForStatus('Stopped',[TimeSpan]::FromSeconds(60)) }
    & sc.exe delete $name | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Suppression SCM échouée.' }
}
$program = Join-Path $env:ProgramFiles 'KermariaVPN\L3RelayActive'
$data = Join-Path $env:ProgramData 'KermariaVPN\L3RelayActive'
if (Test-Path -LiteralPath $program) {
    $source = Get-Content -Raw -LiteralPath (Join-Path $program 'source.json') | ConvertFrom-Json
    if ($source.mode -cne 'ACTIVE_CANDIDATE' -or $source.source_commit -notmatch '^[0-9a-f]{40}$') { throw 'Identité du produit absente.' }
}
if (Test-Path -LiteralPath $data) {
    $config = Get-Content -Raw -LiteralPath (Join-Path $data 'service.json') | ConvertFrom-Json
    if ($config.mode -cne 'ACTIVE_CANDIDATE' -or $config.schema -cne 'kermaria-quic-l3-active-v1') { throw 'Identité des données absente.' }
}
foreach ($path in @($program, $data)) {
    if (Test-Path -LiteralPath $path) {
        if ([IO.Path]::GetFullPath($path) -cne $path) { throw "Chemin de retrait inattendu : $path" }
        $item = Get-Item -LiteralPath $path -Force
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw "Chemin redirigé : $path" }
        $redirects = @(Get-ChildItem -LiteralPath $path -Force -Recurse | Where-Object { ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 })
        if ($redirects.Count) { throw "Lien présent dans $path ; retrait manuel requis." }
        Remove-Item -LiteralPath $path -Recurse -Force
    }
}
Write-Output 'Service et dossiers V2-12 supprimés.'
