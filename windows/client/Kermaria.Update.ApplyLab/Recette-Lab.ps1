param(
    [ValidateSet('Inspecter','Preparer','Appliquer','Reprendre')]
    [string]$Action = 'Inspecter',
    [switch]$CloneIsolee
)
$ErrorActionPreference = 'Stop'
if (-not $CloneIsolee) { throw 'Préciser -CloneIsolee après vérification de la VM DEV jetable.' }
$dir = Join-Path $env:ProgramData 'KermariaVPN\Update\ApplyLab'
$helper = Join-Path $dir 'Helper\Kermaria.Update.ApplyLab.exe'
if ($Action -eq 'Inspecter') {
    Get-Service -Name KermariaVpnLabAgent,KermariaVpnUpdate | Select-Object Name,Status,StartType
    $msi = Join-Path $dir 'incoming.msi'
    Get-FileHash -LiteralPath $msi -Algorithm SHA256 | Select-Object Algorithm,Hash
    Get-AuthenticodeSignature -LiteralPath $msi | Select-Object Status,StatusMessage
    Write-Host 'Vérifier aussi le miniport unique et son état Down ; cette inspection ne prouve pas une session inactive.'
    return
}
if (-not (Test-Path -LiteralPath $helper -PathType Leaf)) { throw 'Helper protégé absent.' }
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Console administrateur requise.' }
$env:KVPN_UPDATE_APPLY = 'LAB_ONLY'
$argument = switch ($Action) { 'Preparer' { '--prepare' } 'Appliquer' { '--apply' } 'Reprendre' { '--reconcile' } }
& $helper $argument
if ($LASTEXITCODE -ne 0) { throw "Helper terminé avec code $LASTEXITCODE" }
