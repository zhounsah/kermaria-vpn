[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$name = 'KermariaVpnQuicL3Active'
$service = Get-Service -Name $name -ErrorAction Stop
if ($service.Status -ne 'Stopped') { Stop-Service -Name $name; $service.WaitForStatus('Stopped',[TimeSpan]::FromSeconds(60)) }
& sc.exe delete $name | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Suppression SCM échouée.' }
foreach ($path in @((Join-Path $env:ProgramFiles 'KermariaVPN\L3RelayActive'), (Join-Path $env:ProgramData 'KermariaVPN\L3RelayActive'))) {
    if (Test-Path -LiteralPath $path) {
        $item = Get-Item -LiteralPath $path -Force
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw "Chemin redirigé : $path" }
        $redirects = @(Get-ChildItem -LiteralPath $path -Force -Recurse | Where-Object { ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 })
        if ($redirects.Count) { throw "Lien présent dans $path ; retrait manuel requis." }
        Remove-Item -LiteralPath $path -Recurse -Force
    }
}
Write-Output 'Service et dossiers V2-12 supprimés.'
