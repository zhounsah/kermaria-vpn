$ErrorActionPreference = 'Stop'
$creds = @{
    QUAL = Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPNDISQual.cred.xml')
    C2 = Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPC2Disposable.cred.xml')
}
$ids = @{
    QUAL = [guid]'40900de7-8bf6-434e-8575-e626c52ecd14'
    C2 = [guid]'69cc8775-23ae-4651-90e7-1804cf8ad68b'
}
$instances = @{
    QUAL = 'ROOT\DEVGEN\{E1990899-7114-4F41-849B-3DEDF0E56199}'
    C2 = 'ROOT\DEVGEN\{7BE5C70E-7AA8-C14A-B9DF-FED88F087314}'
}
$macs = @{ QUAL = 'C6-6D-DD-FE-5A-FB'; C2 = 'BA-E8-34-21-9C-57' }
$result = Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $creds,$ids,$instances,$macs -ScriptBlock {
    param($creds,$ids,$instances,$macs)
    foreach ($role in @('QUAL','C2')) {
        $vm = Get-VM -Id $ids[$role]
        if ($vm.State -ne 'Running' -or $vm.Name -notlike 'KVP-*') { throw "VM mismatch: $role" }
        Invoke-Command -VMId $vm.Id -Credential $creds[$role] -ArgumentList $role,$instances[$role],$macs[$role] -ScriptBlock {
            param($role,$instance,$expectedMac)
            $ErrorActionPreference = 'Stop'
            $expectedGuest = if ($role -eq 'QUAL') { 'KVP-P10-NDISQ1' } else { 'KVP-P10D-C2' }
            if ($env:COMPUTERNAME -ne $expectedGuest) { throw 'Guest mismatch' }
            $device = Get-PnpDevice -InstanceId $instance -ErrorAction Stop
            $hardwareIds = (Get-PnpDeviceProperty -InstanceId $instance -KeyName 'DEVPKEY_Device_HardwareIds' -ErrorAction Stop).Data
            if ($device.Status -ne 'OK' -or 'ROOT\KERMARIAVPNLAB' -notin @($hardwareIds)) { throw 'PnP mismatch' }
            $key = "HKLM:\SYSTEM\CurrentControlSet\Enum\$instance\Device Parameters"
            $reg = Get-Item -LiteralPath $key -ErrorAction Stop
            if ($reg.GetValueKind('KermariaInstanceIdV1') -ne [Microsoft.Win32.RegistryValueKind]::Binary) { throw 'Instance kind mismatch' }
            [byte[]]$bytes = $reg.GetValue('KermariaInstanceIdV1')
            if ($bytes.Length -ne 16 -or -not @($bytes | Where-Object { $_ -ne 0 }).Count) { throw 'Instance value invalid' }
            $nic = @(Get-NetAdapter | Where-Object MacAddress -eq $expectedMac)
            if ($nic.Count -ne 1 -or $nic[0].InterfaceDescription -notlike '*Kermaria*') { throw 'Miniport MAC mismatch' }
            [pscustomobject]@{ Utc=[DateTime]::UtcNow.ToString('o'); Role=$role; Guest=$env:COMPUTERNAME; PnPInstanceId=$instance; HardwareIds=@($hardwareIds); PnPStatus=$device.Status; Mac=$nic[0].MacAddress; IfIndex=$nic[0].ifIndex; InstanceIdHex=[BitConverter]::ToString($bytes).Replace('-','') }
        }
    }
}
$result | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $PSScriptRoot 'instance-ids-readonly.json') -Encoding utf8
$result | ConvertTo-Json -Depth 5
