$ErrorActionPreference = 'Stop'
$credential = Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPC2Disposable.cred.xml')
$result = Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $credential -ScriptBlock {
    param($credential)
    $ErrorActionPreference = 'Stop'
    $id = [guid]'69cc8775-23ae-4651-90e7-1804cf8ad68b'
    $checkpointId = [guid]'c64ff38c-d29f-41be-8496-582400930922'
    $vm = Get-VM -Id $id
    $snap = @(Get-VMSnapshot -VM $vm | Where-Object Id -eq $checkpointId)
    $nic = @(Get-VMNetworkAdapter -VM $vm)
    $switch = Get-VMSwitch -Id ([guid]'f0e42b40-096d-4807-aa63-e3dc077f5a96')
    if ($vm.Name -ne 'KVP-P10D-C2-DISPOSABLE-20261104' -or $vm.State -ne 'Running' -or $snap.Count -ne 1 -or $nic.Count -ne 1 -or $nic[0].MacAddress -ne '00155D00D44E' -or $nic[0].SwitchId -ne $switch.Id -or $switch.SwitchType -ne 'Private' -or (Get-VMFirmware -VM $vm).SecureBoot -ne 'Off') { throw 'C2 host guard failed' }
    $guest = Invoke-Command -VMId $id -Credential $credential -ScriptBlock {
        $ErrorActionPreference = 'Stop'
        if ($env:COMPUTERNAME -ne 'KVP-P10D-C2') { throw 'C2 guest guard failed' }
        $dir = 'C:\LAB_ONLY\C2-25H2-SIGNED-20261104'
        $expected = @{
            'KermariaVpnLabDataTrial.inf' = '1A9D9C37F60D5677C9468BF9AC6E0117EEF9E7FD25528BEA2FE23D05279EADE1'
            'KermariaVpnLabDataTrial.sys' = '99BA3F191D22E902A649D56FBB47F3EB6626CA6337A6B91FEC60513BCC97E267'
            'kermariavpnlabdatatrial.cat' = 'E7A83173537EB74CCB2C71E39176A763E6E0F63A9512F4C58B5ECDE15577EF3B'
            'C2-LAB-signing-public.cer' = '10FD617981418E42CCB02854EC4D9681A1E7DD9AFFBDF505E4623830C69DC384'
        }
        $hashes = foreach ($name in $expected.Keys) {
            $hash = (Get-FileHash -LiteralPath (Join-Path $dir $name) -Algorithm SHA256).Hash
            [pscustomobject]@{ Name = $name; SHA256 = $hash; Match = ($hash -eq $expected[$name]) }
        }
        $thumb = '2703A88BAE3B08D14161EF48D818B35186D0630B'
        $stores = foreach ($store in 'Root','TrustedPublisher') {
            $cert = @(Get-ChildItem -Path "Cert:\LocalMachine\$store" | Where-Object Thumbprint -eq $thumb)
            [pscustomobject]@{ Store = $store; Count = $cert.Count; PublicOnly = ($cert.Count -eq 1 -and -not $cert[0].HasPrivateKey) }
        }
        $os = Get-CimInstance Win32_OperatingSystem
        $deviceGuard = try { Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard -ErrorAction Stop | Select-Object VirtualizationBasedSecurityStatus,SecurityServicesRunning,SecurityServicesConfigured } catch { $null }
        $verifierOutput = (& verifier.exe /querysettings 2>&1 | Out-String)
        $verifierCode = $LASTEXITCODE
        $driverStoreOutput = (& pnputil.exe /enum-drivers /class Net 2>&1 | Out-String)
        $driverStoreCode = $LASTEXITCODE
        $bcd = (& bcdedit.exe /enum '{current}' 2>&1 | Out-String)
        $bcdCode = $LASTEXITCODE
        $pnp = @(Get-PnpDevice | Where-Object { $_.FriendlyName -like '*Kermaria*' -or $_.InstanceId -like 'ROOT\KERMARIAVPNLAB*' } | Select-Object Status,FriendlyName,InstanceId)
        $drivers = @(Get-CimInstance Win32_SystemDriver | Where-Object Name -like '*Kermaria*' | Select-Object Name,State,PathName)
        $net = @(Get-NetAdapter | Select-Object Name,InterfaceDescription,MacAddress,Status,InterfaceGuid,ifIndex)
        $setupApiPath = Join-Path $env:windir 'INF\setupapi.dev.log'
        $setupApi = if (Test-Path -LiteralPath $setupApiPath) { [pscustomobject]@{ Length = (Get-Item -LiteralPath $setupApiPath).Length; SHA256 = (Get-FileHash -LiteralPath $setupApiPath -Algorithm SHA256).Hash } } else { $null }
        [pscustomobject]@{
            Utc = [DateTime]::UtcNow.ToString('o'); Computer = $env:COMPUTERNAME; OS = $os.Caption; OSVersion = $os.Version
            SecureBoot = Confirm-SecureBootUEFI; Bcd = $bcd; BcdCode = $bcdCode; BitLocker = (Get-BitLockerVolume -MountPoint C:).ProtectionStatus.ToString()
            DeviceGuard = $deviceGuard; Hashes = @($hashes); Stores = @($stores); CatalogSignature = (Get-AuthenticodeSignature -LiteralPath (Join-Path $dir 'kermariavpnlabdatatrial.cat')).Status.ToString()
            VerifierCode = $verifierCode; VerifierOutput = $verifierOutput; DriverStoreCode = $driverStoreCode; DriverStoreKermariaMention = ($driverStoreOutput -match '(?i)Kermaria')
            PnP = $pnp; SystemDrivers = $drivers; NetAdapters = $net; SetupApi = $setupApi
        }
    }
    [pscustomobject]@{ Utc = [DateTime]::UtcNow.ToString('o'); VMId = $id; CheckpointId = $checkpointId; SnapshotName = $snap[0].Name; SwitchType = $switch.SwitchType.ToString(); Guest = $guest }
}
$result | ConvertTo-Json -Depth 9 | Set-Content -LiteralPath (Join-Path $PSScriptRoot 'c2-preinstall.json') -Encoding utf8
if ($result.Guest.SecureBoot -or $result.Guest.BcdCode -ne 0 -or $result.Guest.Bcd -notmatch '(?im)^\s*testsigning\s+(yes|oui)\s*$' -or $result.Guest.BitLocker -ne 'Off' -or @($result.Guest.Hashes | Where-Object { -not $_.Match }).Count -ne 0 -or @($result.Guest.Stores | Where-Object { $_.Count -ne 1 -or -not $_.PublicOnly }).Count -ne 0 -or $result.Guest.CatalogSignature -ne 'Valid' -or @($result.Guest.PnP).Count -ne 0 -or @($result.Guest.SystemDrivers).Count -ne 0 -or $result.Guest.DriverStoreCode -ne 0 -or $result.Guest.DriverStoreKermariaMention) { throw 'C2 preinstall gate failed' }
$result | Select-Object Utc,VMId,CheckpointId,SnapshotName,SwitchType,@{N='OS';E={$_.Guest.OS}},@{N='OSVersion';E={$_.Guest.OSVersion}},@{N='HashMatches';E={@($_.Guest.Hashes | Where-Object Match).Count}},@{N='TrustedStores';E={@($_.Guest.Stores | Where-Object {$_.Count -eq 1 -and $_.PublicOnly}).Count}},@{N='PnPCount';E={@($_.Guest.PnP).Count}},@{N='DeviceGuard';E={$_.Guest.DeviceGuard}} | ConvertTo-Json -Depth 5
