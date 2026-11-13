$ErrorActionPreference = 'Stop'
$credential = Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPC2Disposable.cred.xml')
$result = Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $credential -ScriptBlock {
    param($credential)
    $ErrorActionPreference = 'Stop'
    $id = [guid]'69cc8775-23ae-4651-90e7-1804cf8ad68b'
    $cp = [guid]'c64ff38c-d29f-41be-8496-582400930922'
    $vm = Get-VM -Id $id
    $snap = @(Get-VMSnapshot -VM $vm | Where-Object Id -eq $cp)
    $nic = @(Get-VMNetworkAdapter -VM $vm)
    $switch = Get-VMSwitch -Id ([guid]'f0e42b40-096d-4807-aa63-e3dc077f5a96')
    if ($vm.Name -ne 'KVP-P10D-C2-DISPOSABLE-20261104' -or $vm.State -ne 'Running' -or $snap.Count -ne 1 -or $nic.Count -ne 1 -or $nic[0].MacAddress -ne '00155D00D44E' -or $nic[0].SwitchId -ne $switch.Id -or $switch.SwitchType -ne 'Private' -or (Get-VMFirmware -VM $vm).SecureBoot -ne 'On') { throw 'C2 postrestore host guard failed' }
    Invoke-Command -VMId $id -Credential $credential -ScriptBlock {
        $ErrorActionPreference = 'Stop'
        if ($env:COMPUTERNAME -ne 'KVP-P10D-C2') { throw 'C2 guest guard failed' }
        $bcd = (& bcdedit.exe /enum '{current}' 2>&1 | Out-String)
        $bcdCode = $LASTEXITCODE
        $store = (& pnputil.exe /enum-drivers /class Net 2>&1 | Out-String)
        $storeCode = $LASTEXITCODE
        $thumb = '2703A88BAE3B08D14161EF48D818B35186D0630B'
        $stores = foreach ($name in 'Root','TrustedPublisher') { [pscustomobject]@{ Store = $name; Count = @(Get-ChildItem -Path "Cert:\LocalMachine\$name" | Where-Object Thumbprint -eq $thumb).Count } }
        [pscustomobject]@{
            Utc = [DateTime]::UtcNow.ToString('o'); Computer = $env:COMPUTERNAME; SecureBoot = Confirm-SecureBootUEFI
            BcdCode = $bcdCode; TestSigningPresent = ($bcd -match '(?im)^\s*testsigning\s+')
            PnP = @(Get-PnpDevice | Where-Object { $_.FriendlyName -like '*Kermaria*' -or $_.InstanceId -like 'ROOT\DEVGEN*' } | Select-Object Status,FriendlyName,InstanceId)
            SystemDrivers = @(Get-CimInstance Win32_SystemDriver | Where-Object Name -eq 'KermariaVpnLab' | Select-Object Name,State,PathName)
            DriverStoreCode = $storeCode; DriverStoreKermariaMention = ($store -match '(?i)Kermaria')
            SignedStagePresent = Test-Path -LiteralPath 'C:\LAB_ONLY\C2-25H2-SIGNED-20261104'
            DevGenStagePresent = Test-Path -LiteralPath 'C:\LAB_ONLY\C2-DevGen-20261104'
            Stores = @($stores)
            NetAdapters = @(Get-NetAdapter | Select-Object Name,InterfaceDescription,MacAddress,Status)
            Witness = (Get-FileHash -LiteralPath 'C:\LAB_ONLY\KVP-P10D-C2-ROLLBACK-20261104\witness-one.txt' -Algorithm SHA256).Hash
        }
    }
}
$result | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $PSScriptRoot 'postrestore-readonly.json') -Encoding utf8
if (-not $result.SecureBoot -or $result.BcdCode -ne 0 -or $result.TestSigningPresent -or @($result.PnP).Count -ne 0 -or @($result.SystemDrivers).Count -ne 0 -or $result.DriverStoreCode -ne 0 -or $result.DriverStoreKermariaMention -or $result.SignedStagePresent -or $result.DevGenStagePresent -or @($result.Stores | Where-Object Count -ne 0).Count -ne 0 -or $result.Witness -ne '63068F91582DC72F614D29273907FC8A26AB58AF33C3DA55D983CDAA47F6AE1D') { throw 'C2 postinstall rollback validation failed' }
$result | Select-Object Utc,Computer,SecureBoot,TestSigningPresent,@{N='PnPCount';E={@($_.PnP).Count}},@{N='DriverCount';E={@($_.SystemDrivers).Count}},DriverStoreKermariaMention,SignedStagePresent,DevGenStagePresent,Stores,NetAdapters | ConvertTo-Json -Depth 6
