$ErrorActionPreference = 'Stop'
$credential = Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPC2Disposable.cred.xml')
$deviceProof = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'c2-root-device-persistent.json') -Raw | ConvertFrom-Json
if ($deviceProof.ExitCode -ne 0 -or @($deviceProof.NewDevices).Count -ne 1 -or 'ROOT\KERMARIAVPNLAB' -notin @($deviceProof.NewDevices[0].HardwareIds)) { throw 'Reinstall root-device evidence mismatch' }
$instanceId = $deviceProof.NewDevices[0].InstanceId
$result = Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $credential,$instanceId -ScriptBlock {
    param($credential,$instanceId)
    $ErrorActionPreference = 'Stop'
    $id = [guid]'69cc8775-23ae-4651-90e7-1804cf8ad68b'
    $vm = Get-VM -Id $id
    $nic = @(Get-VMNetworkAdapter -VM $vm)
    $snap = @(Get-VMSnapshot -VM $vm | Where-Object Id -eq ([guid]'c64ff38c-d29f-41be-8496-582400930922'))
    $switch = Get-VMSwitch -Id ([guid]'f0e42b40-096d-4807-aa63-e3dc077f5a96')
    if ($vm.Name -ne 'KVP-P10D-C2-DISPOSABLE-20261104' -or $vm.State -ne 'Running' -or $nic.Count -ne 1 -or $nic[0].MacAddress -ne '00155D00D44E' -or $nic[0].SwitchId -ne $switch.Id -or $switch.SwitchType -ne 'Private' -or $snap.Count -ne 1) { throw 'C2 host guard failed' }
    Invoke-Command -VMId $id -Credential $credential -ArgumentList $instanceId -ScriptBlock {
        param($instanceId)
        $ErrorActionPreference = 'Stop'
        if ($env:COMPUTERNAME -ne 'KVP-P10D-C2') { throw 'C2 guest guard failed' }
        $device = Get-PnpDevice -InstanceId $instanceId -ErrorAction Stop
        $properties = foreach ($key in 'DEVPKEY_Device_HardwareIds','DEVPKEY_Device_DriverInfPath','DEVPKEY_Device_ProblemCode','DEVPKEY_Device_Service','DEVPKEY_Device_DriverVersion') {
            try { $p = Get-PnpDeviceProperty -InstanceId $instanceId -KeyName $key -ErrorAction Stop; [pscustomobject]@{ Key = $key; Data = $p.Data; Error = $null } }
            catch { [pscustomobject]@{ Key = $key; Data = $null; Error = $_.Exception.Message } }
        }
        $signedDriver = @(Get-CimInstance Win32_PnPSignedDriver | Where-Object DeviceID -eq $instanceId | Select-Object DeviceID,DeviceName,DriverVersion,DriverDate,InfName,IsSigned,Signer,Manufacturer)
        $service = @(Get-CimInstance Win32_SystemDriver | Where-Object Name -eq 'KermariaVpnLab' | Select-Object Name,State,StartMode,PathName)
        $sysPath = if ($service.Count -eq 1) { $service[0].PathName } else { $null }
        $sysHash = if ($sysPath -and (Test-Path -LiteralPath $sysPath)) { (Get-FileHash -LiteralPath $sysPath -Algorithm SHA256).Hash } else { $null }
        $sysSignature = if ($sysPath -and (Test-Path -LiteralPath $sysPath)) { (Get-AuthenticodeSignature -LiteralPath $sysPath).Status.ToString() } else { $null }
        $adapter = @(Get-NetAdapter | Where-Object InterfaceDescription -eq 'Kermaria VPN Ethernet LAB_ONLY' | Select-Object Name,InterfaceDescription,MacAddress,Status,InterfaceGuid,ifIndex,NetLuid,DriverFileName,DriverVersion,DriverName)
        $pnpOutput = (& pnputil.exe /enum-devices /instanceid $instanceId /drivers 2>&1 | Out-String)
        $pnpCode = $LASTEXITCODE
        $setupApi = Join-Path $env:windir 'INF\setupapi.dev.log'
        $setupMatches = @(Select-String -LiteralPath $setupApi -Pattern 'KermariaVpnLabDataTrial',$instanceId -SimpleMatch | Select-Object -Last 35 | ForEach-Object { "{0}: {1}" -f $_.LineNumber,$_.Line })
        $ci = try { @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-CodeIntegrity/Operational'; StartTime = (Get-Date).AddMinutes(-25) } -ErrorAction Stop | Where-Object Message -match '(?i)Kermaria' | Select-Object TimeCreated,Id,LevelDisplayName,Message) } catch { @() }
        [pscustomobject]@{
            Utc = [DateTime]::UtcNow.ToString('o'); Computer = $env:COMPUTERNAME
            Device = $device | Select-Object Status,Class,FriendlyName,InstanceId; Properties = @($properties); PnPSignedDriver = $signedDriver
            SystemDriver = $service; InstalledSysPath = $sysPath; InstalledSysSHA256 = $sysHash; InstalledSysSignature = $sysSignature
            Adapter = $adapter; PnPUtilCode = $pnpCode; PnPUtilOutput = $pnpOutput; SetupApiMatches = $setupMatches; CodeIntegrityEvents = $ci
            SecureBoot = Confirm-SecureBootUEFI; CheckpointPresent = $true
        }
    }
}
$result | ConvertTo-Json -Depth 9 | Set-Content -LiteralPath (Join-Path $PSScriptRoot 'c2-installed-readonly.json') -Encoding utf8
$result | Select-Object Utc,Computer,Device,PnPSignedDriver,SystemDriver,InstalledSysSHA256,InstalledSysSignature,Adapter,PnPUtilCode,@{N='CodeIntegrityEventCount';E={@($_.CodeIntegrityEvents).Count}} | ConvertTo-Json -Depth 8
