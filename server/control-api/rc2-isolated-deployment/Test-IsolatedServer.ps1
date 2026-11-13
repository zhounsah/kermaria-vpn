[CmdletBinding()]
param(
    [Parameter(Mandatory)][guid]$ExpectedSmbiosUuid,
    [Parameter(Mandatory)][ValidateSet('198.18.10.1','198.18.20.1','198.18.30.1','10.253.10.1','10.253.20.1')][string[]]$MachineAddress,
    [Parameter(Mandatory)][ValidateRange(1,65535)][int]$MachinePort,
    [Parameter(Mandatory)][ValidateRange(1,65535)][int]$AdminPort,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ServerCertificateSha256,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$RootCertificateSha256
)
$ErrorActionPreference = 'Stop'
$os = Get-CimInstance Win32_OperatingSystem
$bios = Get-CimInstance Win32_ComputerSystemProduct
$hostInfo = Get-CimInstance Win32_ComputerSystem
if ($os.ProductType -eq 1 -or $os.BuildNumber -ne '26100') { throw 'Windows Server 2025 requis.' }
if ([guid]$bios.UUID -ne $ExpectedSmbiosUuid -or $hostInfo.Manufacturer -ne 'Microsoft Corporation' -or $hostInfo.Model -notmatch 'Virtual Machine') { throw 'Identité Hyper-V invitée incorrecte.' }
if (Get-Service -Name 'KermariaVpnControlApiV212' -ErrorAction SilentlyContinue) { throw 'Service API V2-12 déjà présent : intervention de migration distincte requise.' }
if ($MachinePort -eq $AdminPort) { throw 'Ports API et machine identiques.' }
foreach ($port in @($MachinePort,$AdminPort)) { if (Get-NetTCPConnection -State Listen -LocalPort $port -ErrorAction SilentlyContinue) { throw "Port TCP déjà occupé : $port" } }
if ($MachineAddress.Count -lt 1 -or $MachineAddress.Count -gt 2 -or @($MachineAddress | Select-Object -Unique).Count -ne $MachineAddress.Count) { throw 'Liste des adresses machine invalide.' }
foreach ($address in $MachineAddress) { $ip = @(Get-NetIPAddress -AddressFamily IPv4 -IPAddress $address -ErrorAction SilentlyContinue); if ($ip.Count -ne 1) { throw "Adresse machine absente ou ambiguë : $address" } }
if (Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue) { throw 'Route IPv4 par défaut présente : isolation à revoir.' }
function Find-Cert([string]$store, [string]$hash) {
    $certs = @(Get-ChildItem "Cert:\LocalMachine\$store" | Where-Object { ([BitConverter]::ToString(([Security.Cryptography.SHA256]::Create()).ComputeHash($_.RawData))).Replace('-','').ToLowerInvariant() -ceq $hash })
    if ($certs.Count -ne 1) { throw "Certificat $store absent ou ambigu." }
    return $certs[0]
}
$server = Find-Cert 'My' $ServerCertificateSha256
$root = Find-Cert 'Root' $RootCertificateSha256
if (-not $server.HasPrivateKey) { throw 'Clé privée serveur absente.' }
$vpn = Get-Service 'KermariaVpnQuicL3Active' -ErrorAction SilentlyContinue
[pscustomobject]@{scope='LAB_ONLY';computer=$env:COMPUTERNAME;uuid=$bios.UUID;build=$os.BuildNumber;machineAddress=$MachineAddress;machinePort=$MachinePort;adminPort=$AdminPort;serverCert=$ServerCertificateSha256;rootCert=$RootCertificateSha256;serverPrivateKeyPresent=$server.HasPrivateKey;activeVpnService=if ($vpn) { $vpn.Status.ToString() } else { 'absent' }} | ConvertTo-Json -Compress
