$ErrorActionPreference = 'Stop'
$credential = Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPC2Disposable.cred.xml')
$vmId = [guid]'69cc8775-23ae-4651-90e7-1804cf8ad68b'
$checkpointId = [guid]'c64ff38c-d29f-41be-8496-582400930922'
$expected = @{
    'KermariaVpnLabDataTrial.inf' = '1A9D9C37F60D5677C9468BF9AC6E0117EEF9E7FD25528BEA2FE23D05279EADE1'
    'KermariaVpnLabDataTrial.sys' = '99BA3F191D22E902A649D56FBB47F3EB6626CA6337A6B91FEC60513BCC97E267'
    'kermariavpnlabdatatrial.cat' = 'E7A83173537EB74CCB2C71E39176A763E6E0F63A9512F4C58B5ECDE15577EF3B'
    'C2-LAB-signing-public.cer' = '10FD617981418E42CCB02854EC4D9681A1E7DD9AFFBDF505E4623830C69DC384'
}
$result = Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $credential,$vmId,$checkpointId,$expected -ScriptBlock {
    param($credential,$vmId,$checkpointId,$expected)
    $ErrorActionPreference = 'Stop'
    $vm = Get-VM -Id $vmId
    $checkpoint = @(Get-VMSnapshot -VM $vm | Where-Object Id -eq $checkpointId)
    $nic = @(Get-VMNetworkAdapter -VM $vm)
    $switch = Get-VMSwitch -Id ([guid]'f0e42b40-096d-4807-aa63-e3dc077f5a96')
    if ($vm.Name -ne 'KVP-P10D-C2-DISPOSABLE-20261104' -or $vm.State -ne 'Running' -or $checkpoint.Count -ne 1 -or $nic.Count -ne 1 -or $nic[0].MacAddress -ne '00155D00D44E' -or $nic[0].SwitchId -ne $switch.Id -or $switch.SwitchType -ne 'Private' -or (Get-VMFirmware -VM $vm).SecureBoot -ne 'Off') { throw 'C2 host identity or isolation mismatch' }
    $guest = Invoke-Command -VMId $vmId -Credential $credential -ArgumentList $expected -ScriptBlock {
        param($expected)
        $ErrorActionPreference = 'Stop'
        if ($env:COMPUTERNAME -ne 'KVP-P10D-C2') { throw 'C2 guest identity mismatch' }
        $directory = 'C:\LAB_ONLY\C2-25H2-SIGNED-20261104'
        $files = foreach ($name in $expected.Keys) {
            $hash = (Get-FileHash -LiteralPath (Join-Path $directory $name) -Algorithm SHA256).Hash
            [pscustomobject]@{ Name = $name; SHA256 = $hash; Expected = $expected[$name]; Match = ($hash -eq $expected[$name]) }
        }
        $thumbprint = '2703A88BAE3B08D14161EF48D818B35186D0630B'
        $stores = foreach ($store in 'Root','TrustedPublisher','My') {
            $certificates = @(Get-ChildItem -Path "Cert:\LocalMachine\$store" | Where-Object Thumbprint -eq $thumbprint)
            [pscustomobject]@{ Store = "LocalMachine\$store"; Count = $certificates.Count; PublicOnly = ($certificates.Count -eq 1 -and -not $certificates[0].HasPrivateKey) }
        }
        $catalog = Get-AuthenticodeSignature -LiteralPath (Join-Path $directory 'kermariavpnlabdatatrial.cat')
        $pnp = @(Get-PnpDevice | Where-Object { $_.FriendlyName -like '*Kermaria*' -or $_.InstanceId -like 'ROOT\KERMARIAVPNLAB*' } | Select-Object Status,FriendlyName,InstanceId)
        $drivers = @(Get-CimInstance Win32_SystemDriver | Where-Object Name -like '*Kermaria*' | Select-Object Name,State,PathName)
        $storeOutput = (& pnputil.exe /enum-drivers /class Net 2>&1 | Out-String)
        $storeCode = $LASTEXITCODE
        $bcd = (& bcdedit.exe /enum '{current}' 2>&1 | Out-String)
        $bcdCode = $LASTEXITCODE
        [pscustomobject]@{
            Utc = [DateTime]::UtcNow.ToString('o'); Computer = $env:COMPUTERNAME; Files = @($files); Stores = @($stores)
            CatalogStatus = $catalog.Status.ToString(); CatalogSigner = $catalog.SignerCertificate.Thumbprint
            SecureBoot = Confirm-SecureBootUEFI; BcdTestSigning = ($bcd -match '(?im)^\s*testsigning\s+(yes|oui)\s*$'); BcdCode = $bcdCode
            KermariaPnp = $pnp; KermariaSystemDrivers = $drivers; DriverStoreCode = $storeCode; DriverStoreKermariaMention = ($storeOutput -match '(?i)Kermaria')
        }
    }
    [pscustomobject]@{ Utc = [DateTime]::UtcNow.ToString('o'); VMId = $vmId; CheckpointId = $checkpointId; VMState = $vm.State.ToString(); SecureBoot = (Get-VMFirmware -VM $vm).SecureBoot.ToString(); NicMac = $nic[0].MacAddress; SwitchId = $switch.Id; SwitchType = $switch.SwitchType.ToString(); Guest = $guest }
}
$result | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $PSScriptRoot 'final-c2-readonly.json') -Encoding utf8
if (@($result.Guest.Files | Where-Object { -not $_.Match }).Count -ne 0 -or $result.Guest.CatalogStatus -ne 'Valid' -or $result.Guest.CatalogSigner -ne '2703A88BAE3B08D14161EF48D818B35186D0630B' -or -not $result.Guest.BcdTestSigning -or $result.Guest.SecureBoot -or $result.Guest.DriverStoreCode -ne 0) { throw 'Final C2 state mismatch' }
$result | Select-Object Utc,VMId,CheckpointId,VMState,SecureBoot,SwitchType,@{N='FilesMatch';E={@($_.Guest.Files | Where-Object Match).Count}},@{N='Stores';E={$_.Guest.Stores}},@{N='PnPCount';E={@($_.Guest.KermariaPnp).Count}},@{N='DriverStoreKermariaMention';E={$_.Guest.DriverStoreKermariaMention}} | ConvertTo-Json -Depth 5
