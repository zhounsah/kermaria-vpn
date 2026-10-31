# LAB_ONLY — inventaire de l'invité courant ; aucun changement, trafic ou installation.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
[pscustomobject]@{ Computer = $env:COMPUTERNAME; CapturedUtc = [DateTime]::UtcNow.ToString('o'); OS = (Get-CimInstance Win32_OperatingSystem).Caption; Version = [Environment]::OSVersion.VersionString }
try { [pscustomobject]@{ SecureBoot = (Confirm-SecureBootUEFI -ErrorAction Stop) } } catch { Write-Warning "Secure Boot non déterminé : $($_.Exception.Message)" }
try {
    $dg = Get-CimInstance -Namespace root/Microsoft/Windows/DeviceGuard -ClassName Win32_DeviceGuard -ErrorAction Stop
    [pscustomobject]@{ VbsStatus = $dg.VirtualizationBasedSecurityStatus; SecurityServicesRunning = @($dg.SecurityServicesRunning) -join ',' }
} catch { Write-Warning "Device Guard non déterminé : $($_.Exception.Message)" }
foreach ($name in @('Get-NetAdapter', 'Get-NetIPAddress', 'Get-NetRoute', 'Get-NetNeighbor')) {
    try {
        switch ($name) {
            'Get-NetAdapter' { Get-NetAdapter -IncludeHidden -ErrorAction Stop | Select-Object Name, InterfaceDescription, InterfaceGuid, MacAddress, Status, ifIndex }
            'Get-NetIPAddress' { Get-NetIPAddress -ErrorAction Stop | Select-Object InterfaceIndex, AddressFamily, IPAddress, PrefixLength }
            'Get-NetRoute' { Get-NetRoute -ErrorAction Stop | Select-Object InterfaceIndex, DestinationPrefix, NextHop, RouteMetric }
            'Get-NetNeighbor' { Get-NetNeighbor -ErrorAction Stop | Select-Object InterfaceIndex, IPAddress, LinkLayerAddress, State }
        }
    } catch { Write-Warning "$name : collecte impossible : $($_.Exception.Message)" }
}
