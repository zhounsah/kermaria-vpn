$ErrorActionPreference = 'Stop'
$credential = Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPNDISQual.cred.xml')
$result = Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $credential -ScriptBlock {
    param($credential)
    $ErrorActionPreference = 'Stop'
    $id = [guid]'40900de7-8bf6-434e-8575-e626c52ecd14'
    $vm = Get-VM -Id $id
    $nics = @(Get-VMNetworkAdapter -VM $vm)
    $private = Get-VMSwitch -Id ([guid]'b1d46dbf-e293-474a-a455-07abfa885d3d')
    if ($vm.Name -ne 'KVP-P10-NDIS-QUAL-01' -or $vm.State -ne 'Running' -or $nics.Count -ne 2 -or @($nics | Where-Object { $_.Name -eq 'KVP-P10D-QUIC-A' -and $_.MacAddress -eq '00155D00D44D' -and $_.SwitchId -eq $private.Id }).Count -ne 1 -or $private.SwitchType -ne 'Private') { throw 'QUAL host identity/isolation mismatch' }
    $guest = Invoke-Command -VMId $id -Credential $credential -ScriptBlock {
        $ErrorActionPreference = 'Stop'
        $os = Get-CimInstance Win32_OperatingSystem
        $adapters = @(Get-NetAdapter | Select-Object Name,InterfaceDescription,MacAddress,Status,InterfaceGuid,ifIndex,NetLuid,DriverFileName,DriverVersion,DriverName)
        $pnp = @(Get-PnpDevice | Where-Object { $_.FriendlyName -like '*Kermaria*' -or $_.InstanceId -like 'ROOT\KERMARIAVPNLAB*' -or $_.InstanceId -like 'ROOT\DEVGEN*' } | Select-Object Status,Class,FriendlyName,InstanceId)
        $pnpProperties = foreach ($device in $pnp) {
            $properties = foreach ($key in 'DEVPKEY_Device_HardwareIds','DEVPKEY_Device_DriverInfPath','DEVPKEY_Device_ProblemCode','DEVPKEY_Device_Service') {
                try { $property = Get-PnpDeviceProperty -InstanceId $device.InstanceId -KeyName $key -ErrorAction Stop; [pscustomobject]@{ Key = $key; Data = $property.Data; Error = $null } }
                catch { [pscustomobject]@{ Key = $key; Data = $null; Error = $_.Exception.Message } }
            }
            [pscustomobject]@{ InstanceId = $device.InstanceId; Properties = @($properties) }
        }
        $systemDriver = @(Get-CimInstance Win32_SystemDriver | Where-Object Name -eq 'KermariaVpnLab' | Select-Object Name,State,StartMode,PathName)
        $sys = if ($systemDriver.Count -eq 1) { $systemDriver[0].PathName } else { $null }
        $service = @(Get-CimInstance Win32_Service | Where-Object Name -eq 'KermariaVpnLabAgent' | Select-Object Name,State,StartMode,StartName,PathName)
        $ips = @(Get-NetIPAddress -AddressFamily IPv4 | Select-Object InterfaceAlias,InterfaceIndex,IPAddress,PrefixLength)
        $routes = @(Get-NetRoute -AddressFamily IPv4 | Select-Object DestinationPrefix,NextHop,InterfaceIndex)
        [pscustomobject]@{
            Utc = [DateTime]::UtcNow.ToString('o'); Computer = $env:COMPUTERNAME; OS = $os.Caption; OSVersion = $os.Version
            Adapters = $adapters; PnP = $pnp; PnPProperties = @($pnpProperties); SystemDriver = $systemDriver
            InstalledSysSHA256 = if ($sys -and (Test-Path -LiteralPath $sys)) { (Get-FileHash -LiteralPath $sys -Algorithm SHA256).Hash } else { $null }
            AgentService = $service; IPv4 = $ips; Routes = $routes
        }
    }
    [pscustomobject]@{ Utc = [DateTime]::UtcNow.ToString('o'); VMId = $id; VMState = $vm.State.ToString(); Nics = @($nics | Select-Object Name,MacAddress,SwitchName,SwitchId); PrivateSwitch = $private.Name; Guest = $guest }
}
$result | ConvertTo-Json -Depth 9 | Set-Content -LiteralPath (Join-Path $PSScriptRoot 'qual-pnp-readonly.json') -Encoding utf8
$result | Select-Object Utc,VMId,VMState,PrivateSwitch,@{N='Guest';E={$_.Guest.Computer}},@{N='PnP';E={$_.Guest.PnP}},@{N='SystemDriver';E={$_.Guest.SystemDriver}},@{N='SysSHA256';E={$_.Guest.InstalledSysSHA256}},@{N='Adapters';E={$_.Guest.Adapters}},@{N='AgentService';E={$_.Guest.AgentService}} | ConvertTo-Json -Depth 8
