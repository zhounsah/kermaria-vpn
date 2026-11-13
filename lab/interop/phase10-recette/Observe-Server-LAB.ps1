# LAB_ONLY : observation locale, sans transfert, création de processus ou socket.
# La référence est une déclaration de l'opérateur, pas une preuve technique d'autorisation.
[CmdletBinding()]
param(
    [string]$LabOnly,
    [string]$ProvisioningAuthorization,
    [int]$ServerProcessId,
    [int]$ExpectedPort
)
$ErrorActionPreference = 'Stop'
if ($LabOnly -cne 'LAB_ONLY' -or [string]::IsNullOrWhiteSpace($ProvisioningAuthorization) -or
    $ProvisioningAuthorization.Length -gt 256 -or $ProvisioningAuthorization -match '[\x00-\x1f\x7f]' -or
    $ServerProcessId -le 0 -or $ExpectedPort -lt 1 -or $ExpectedPort -gt 65535) {
    throw 'Observation refusée : autorisation de provisionnement, LAB_ONLY, PID et port explicites requis.'
}
if ($env:COMPUTERNAME -cne 'KVP-P10-SERVER') { throw 'Observation refusée : nom invité serveur inattendu.' }

$expectedHash = '160D454841DD665F172AB4CBC455A2E1B8A552FEF7D9B39276837B8566F7FF71'
$process = Get-Process -Id $ServerProcessId -ErrorAction Stop
$startedUtc = $process.StartTime.ToUniversalTime().ToString('o')
$binary = $process.MainModule.FileName
if (-not $binary) { throw 'Chemin du processus indisponible.' }
$actualHash = (Get-FileHash -LiteralPath $binary -Algorithm SHA256 -ErrorAction Stop).Hash
if ($actualHash -cne $expectedHash) { throw 'Empreinte du binaire serveur inattendue.' }
$addresses = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop | ForEach-Object { $_.IPAddress })
foreach ($required in @('198.18.10.1', '198.18.20.1')) {
    if (@($addresses | Where-Object { $_ -ceq $required }).Count -ne 1) { throw 'Adresse serveur attendue absente ou dupliquée.' }
}
$sockets = @(Get-NetUDPEndpoint -OwningProcess $ServerProcessId -ErrorAction Stop)
$expected = @('198.18.10.1', '198.18.20.1')
if ($sockets.Count -ne 2) { throw 'Nombre de sockets UDP du processus inattendu.' }
foreach ($ip in $expected) {
    if (@($sockets | Where-Object { $_.LocalAddress -ceq $ip -and $_.LocalPort -eq $ExpectedPort }).Count -ne 1) {
        throw 'Écoute UDP absente ou différente du port et des deux adresses attendues.'
    }
}
# Réduire le risque de confusion de PID pendant le relevé ; ceci reste un instantané.
$after = Get-Process -Id $ServerProcessId -ErrorAction Stop
if ($after.StartTime.ToUniversalTime().ToString('o') -cne $startedUtc -or
    $after.MainModule.FileName -cne $binary) { throw 'Processus remplacé pendant le relevé.' }
[pscustomobject]@{
    Mode = 'LAB_ONLY_READ_ONLY'; CheckedUtc = [DateTime]::UtcNow.ToString('o')
    Guest = $env:COMPUTERNAME; ProcessId = $ServerProcessId; ProcessStartedUtc = $startedUtc
    Binary = $binary; BinarySha256 = $actualHash; Port = $ExpectedPort
    Listeners = @($sockets | ForEach-Object { [pscustomobject]@{ Address = $_.LocalAddress; Port = $_.LocalPort } })
    InterVmSessionProven = $false; ProvisioningAuthorizationIndependentlyVerified = $false
} | ConvertTo-Json -Depth 5
