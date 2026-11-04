$ErrorActionPreference = 'Stop'
$credential = Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPC2Disposable.cred.xml')
$deviceProof = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'c2-root-device-persistent.json') -Raw | ConvertFrom-Json
if ($deviceProof.ExitCode -ne 0 -or @($deviceProof.NewDevices).Count -ne 1 -or 'ROOT\KERMARIAVPNLAB' -notin @($deviceProof.NewDevices[0].HardwareIds)) { throw 'Reinstall root-device evidence mismatch' }
$deviceId = $deviceProof.NewDevices[0].InstanceId
$result = Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $credential,$deviceId -ScriptBlock {
    param($credential,$deviceId)
    $ErrorActionPreference = 'Stop'
    $id = [guid]'69cc8775-23ae-4651-90e7-1804cf8ad68b'
    $checkpointId = [guid]'c64ff38c-d29f-41be-8496-582400930922'
    $vm = Get-VM -Id $id
    $snap = @(Get-VMSnapshot -VM $vm | Where-Object Id -eq $checkpointId)
    $nic = @(Get-VMNetworkAdapter -VM $vm)
    $switch = Get-VMSwitch -Id ([guid]'f0e42b40-096d-4807-aa63-e3dc077f5a96')
    if ($vm.Name -ne 'KVP-P10D-C2-DISPOSABLE-20261104' -or $vm.State -ne 'Running' -or $snap.Count -ne 1 -or $nic.Count -ne 1 -or $nic[0].MacAddress -ne '00155D00D44E' -or $nic[0].SwitchId -ne $switch.Id -or $switch.SwitchType -ne 'Private') { throw 'C2 host guard failed' }
    Invoke-Command -VMId $id -Credential $credential -ArgumentList $deviceId -ScriptBlock {
        param($deviceId)
        $ErrorActionPreference = 'Stop'
        if ($env:COMPUTERNAME -ne 'KVP-P10D-C2' -or (Confirm-SecureBootUEFI)) { throw 'C2 guest/test-mode guard failed' }
        $directory = 'C:\LAB_ONLY\C2-25H2-SIGNED-20261104'
        $expected = @{
            'KermariaVpnLabDataTrial.inf' = '1A9D9C37F60D5677C9468BF9AC6E0117EEF9E7FD25528BEA2FE23D05279EADE1'
            'KermariaVpnLabDataTrial.sys' = '99BA3F191D22E902A649D56FBB47F3EB6626CA6337A6B91FEC60513BCC97E267'
            'kermariavpnlabdatatrial.cat' = 'E7A83173537EB74CCB2C71E39176A763E6E0F63A9512F4C58B5ECDE15577EF3B'
        }
        foreach ($name in $expected.Keys) {
            if ((Get-FileHash -LiteralPath (Join-Path $directory $name) -Algorithm SHA256).Hash -ne $expected[$name]) { throw "Package hash mismatch: $name" }
        }
        $thumb = '2703A88BAE3B08D14161EF48D818B35186D0630B'
        foreach ($store in 'Root','TrustedPublisher') {
            $cert = @(Get-ChildItem -Path "Cert:\LocalMachine\$store" | Where-Object Thumbprint -eq $thumb)
            if ($cert.Count -ne 1 -or $cert[0].HasPrivateKey) { throw "Certificate store mismatch: $store" }
        }
        $catalog = Get-AuthenticodeSignature -LiteralPath (Join-Path $directory 'kermariavpnlabdatatrial.cat')
        $bcd = (& bcdedit.exe /enum '{current}' 2>&1 | Out-String)
        $bcdCode = $LASTEXITCODE
        $device = Get-PnpDevice -InstanceId $deviceId -ErrorAction Stop
        $hardwareId = @(Get-PnpDeviceProperty -InstanceId $deviceId -KeyName 'DEVPKEY_Device_HardwareIds' -ErrorAction Stop | Select-Object -ExpandProperty Data)
        $driverStoreBefore = (& pnputil.exe /enum-drivers /class Net 2>&1 | Out-String)
        $driverStoreBeforeCode = $LASTEXITCODE
        $systemDriverBefore = @(Get-CimInstance Win32_SystemDriver | Where-Object Name -eq 'KermariaVpnLab')
        if ($catalog.Status -ne 'Valid' -or $catalog.SignerCertificate.Thumbprint -ne $thumb -or $bcdCode -ne 0 -or $bcd -notmatch '(?im)^\s*testsigning\s+(yes|oui)\s*$' -or $device.Status -ne 'OK' -or 'ROOT\KERMARIAVPNLAB' -notin $hardwareId -or $driverStoreBeforeCode -ne 0 -or $driverStoreBefore -match '(?i)Kermaria' -or $systemDriverBefore.Count -ne 0) { throw 'C2 install precondition failed' }
        $inf = Join-Path $directory 'KermariaVpnLabDataTrial.inf'
        $ErrorActionPreference = 'Continue'
        $output = (& pnputil.exe /add-driver $inf /install 2>&1 | Out-String)
        $exitCode = $LASTEXITCODE
        $ErrorActionPreference = 'Stop'
        $deviceAfter = Get-PnpDevice -InstanceId $deviceId -ErrorAction SilentlyContinue | Select-Object Status,Class,FriendlyName,InstanceId
        $driverStoreAfter = (& pnputil.exe /enum-drivers /class Net 2>&1 | Out-String)
        $driverStoreAfterCode = $LASTEXITCODE
        $systemDriverAfter = @(Get-CimInstance Win32_SystemDriver | Where-Object Name -eq 'KermariaVpnLab' | Select-Object Name,State,PathName)
        $netAdapters = @(Get-NetAdapter | Select-Object Name,InterfaceDescription,MacAddress,Status,InterfaceGuid,ifIndex)
        $setupApi = Join-Path $env:windir 'INF\setupapi.dev.log'
        [pscustomobject]@{
            Utc = [DateTime]::UtcNow.ToString('o'); Computer = $env:COMPUTERNAME; DeviceId = $deviceId
            Command = "pnputil.exe /add-driver $inf /install"; ExitCode = $exitCode; Output = $output
            CatalogSigner = $catalog.SignerCertificate.Thumbprint; PackageSHA256 = $expected
            DeviceBefore = $device | Select-Object Status,Class,FriendlyName,InstanceId; DeviceAfter = $deviceAfter
            DriverStoreBeforeKermariaMention = ($driverStoreBefore -match '(?i)Kermaria'); DriverStoreAfterCode = $driverStoreAfterCode; DriverStoreAfterKermariaMention = ($driverStoreAfter -match '(?i)Kermaria')
            SystemDrivers = $systemDriverAfter; NetAdapters = $netAdapters
            SetupApiLength = (Get-Item -LiteralPath $setupApi).Length; SetupApiSHA256 = (Get-FileHash -LiteralPath $setupApi -Algorithm SHA256).Hash
        }
    }
}
$result | ConvertTo-Json -Depth 9 | Set-Content -LiteralPath (Join-Path $PSScriptRoot 'c2-install-attempt.json') -Encoding utf8
$result | Select-Object Utc,Computer,DeviceId,Command,ExitCode,Output,DeviceBefore,DeviceAfter,DriverStoreAfterKermariaMention,SystemDrivers,NetAdapters | ConvertTo-Json -Depth 7
