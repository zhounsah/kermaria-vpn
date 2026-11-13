$ErrorActionPreference = 'Stop'
$source = 'D:\KermariaVPN-Speed8-20261110\client.vhdx'
$destination = 'F:\KermariaVPN\LAB-Speed8-20261110\client\client.vhdx'
$session = New-PSSession -ComputerName 'KERMARIA-SRV-01.home.bzh'
try {
    $exists = Invoke-Command -Session $session -ArgumentList $destination -ScriptBlock { param($path) Test-Path -LiteralPath $path }
    if ($exists) { throw 'La destination existe déjà : contrôle manuel nécessaire.' }
    Copy-Item -LiteralPath $source -Destination $destination -ToSession $session
    $localHash = (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash
    $remoteHash = Invoke-Command -Session $session -ArgumentList $destination -ScriptBlock { param($path) (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash }
    if ($localHash -cne $remoteHash) { throw 'Empreintes du VHDX différentes.' }
    Write-Output "LAB_ONLY : transfert vérifié SHA-256 $localHash"
} finally {
    Remove-PSSession $session
}
