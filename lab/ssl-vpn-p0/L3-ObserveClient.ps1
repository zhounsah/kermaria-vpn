[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Before','Connected','After')][string]$Phase,
    [Parameter(Mandatory)][guid]$InterfaceId,
    [Parameter(Mandatory)][string]$WintunDll
)
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -cne 'KVP-P0-CLONE1' -or $InterfaceId -eq [guid]::Empty) { throw 'Clone ou interface non reconnus.' }
# This guest-local guard does not identify a VM. The caller must first verify
# the clone VM GUID, isolation, guest identity and authorized transport.
$dll = Get-Item -LiteralPath $WintunDll -ErrorAction Stop
if ($dll.PSIsContainer -or ($dll.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $dll.Name -cne 'wintun.dll') { throw 'DLL Wintun invalide.' }
$signature = Get-AuthenticodeSignature -LiteralPath $dll.FullName
$hash = (Get-FileHash -LiteralPath $dll.FullName -Algorithm SHA256).Hash
if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Thumbprint -cne 'DF98E075A012ED8C86FBCF14854B8F9555CB3D45' -or
    $hash -cne 'E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE') { throw 'Signature ou empreinte Wintun non reconnue.' }
$adapters = @(Get-NetAdapter -IncludeHidden | Where-Object { [guid]$_.InterfaceGuid -eq $InterfaceId })
if ($adapters.Count -gt 1) { throw 'Identité interface ambiguë.' }
if ($Phase -eq 'Connected' -and $adapters.Count -ne 1) { throw 'Interface Wintun absente.' }
if ($adapters.Count -eq 1 -and $adapters[0].InterfaceDescription -notmatch '(?i)wintun') { throw 'Interface présente non attribuée à Wintun.' }
$addresses = @(); $routes = @(); $dns = @(); $mtu = $null; $adapter = $null
if ($adapters.Count -eq 1) {
    $a = $adapters[0]; $index = $a.ifIndex
    $adapter = [ordered]@{interfaceId=$InterfaceId.ToString('D'); index=$index; alias=$a.Name; description=$a.InterfaceDescription; status=$a.Status.ToString()}
    $addresses = @(Get-NetIPAddress -InterfaceIndex $index -ErrorAction Stop | Select-Object AddressFamily,IPAddress,PrefixLength,PrefixOrigin,AddressState)
    $routes = @(Get-NetRoute -InterfaceIndex $index -ErrorAction Stop | Select-Object AddressFamily,DestinationPrefix,NextHop,RouteMetric,Protocol,PolicyStore)
    $dns = @(Get-DnsClientServerAddress -InterfaceIndex $index -ErrorAction Stop | Select-Object AddressFamily,ServerAddresses)
    $mtu = @(Get-NetIPInterface -InterfaceIndex $index -ErrorAction Stop | Select-Object AddressFamily,NlMtu,ConnectionState)
}
$service = Get-CimInstance Win32_Service -Filter "Name='KermariaVpnClientService'" -ErrorAction Stop
if ($null -eq $service) { throw 'Service client absent.' }
[ordered]@{ schema='kermaria-l3-client-observation-v1'; utc=[DateTimeOffset]::UtcNow.ToString('o'); computer=$env:COMPUTERNAME;
    phase=$Phase; wintunDllSha256=$hash; wintunSignature=$signature.Status.ToString(); interface=$adapter;
    addresses=$addresses; routes=$routes; dns=$dns; mtu=$mtu;
    service=[ordered]@{name=$service.Name;state=$service.State;processId=$service.ProcessId;startName=$service.StartName} } | ConvertTo-Json -Depth 8
