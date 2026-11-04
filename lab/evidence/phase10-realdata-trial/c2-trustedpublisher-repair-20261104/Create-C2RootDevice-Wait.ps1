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
    if ($vm.Name -ne 'KVP-P10D-C2-DISPOSABLE-20261104' -or $vm.State -ne 'Running' -or $snap.Count -ne 1 -or $nic.Count -ne 1 -or $nic[0].MacAddress -ne '00155D00D44E' -or $nic[0].SwitchId -ne $switch.Id -or $switch.SwitchType -ne 'Private') { throw 'C2 host identity/isolation mismatch' }
    Invoke-Command -VMId $id -Credential $credential -ScriptBlock {
        $ErrorActionPreference = 'Stop'
        if ($env:COMPUTERNAME -ne 'KVP-P10D-C2' -or (Confirm-SecureBootUEFI)) { throw 'C2 guest/test-mode mismatch' }
        $tool = 'C:\LAB_ONLY\C2-DevGen-20261104\devgen.exe'
        $hash = (Get-FileHash -LiteralPath $tool -Algorithm SHA256).Hash
        $signature = (Get-AuthenticodeSignature -LiteralPath $tool).Status.ToString()
        $inf = 'C:\LAB_ONLY\C2-25H2-SIGNED-20261104\KermariaVpnLabDataTrial.inf'
        $cat = 'C:\LAB_ONLY\C2-25H2-SIGNED-20261104\kermariavpnlabdatatrial.cat'
        $stores = @('Root','TrustedPublisher') | ForEach-Object { @(Get-ChildItem -Path "Cert:\LocalMachine\$_" | Where-Object Thumbprint -eq '2703A88BAE3B08D14161EF48D818B35186D0630B').Count }
        $before = @(Get-PnpDevice | Where-Object InstanceId -like 'ROOT\DEVGEN*' | Select-Object InstanceId,Status,FriendlyName)
        $kermariaBefore = @(Get-PnpDevice | Where-Object { $_.FriendlyName -like '*Kermaria*' -or $_.InstanceId -like 'ROOT\KERMARIAVPNLAB*' })
        if ($hash -ne 'AD37B38853566B750BF4B6CB21EEFE771E567E6CDB9C7A79C716A0E64BD23170' -or $signature -ne 'Valid' -or (Get-FileHash -LiteralPath $inf -Algorithm SHA256).Hash -ne '1A9D9C37F60D5677C9468BF9AC6E0117EEF9E7FD25528BEA2FE23D05279EADE1' -or (Get-FileHash -LiteralPath $cat -Algorithm SHA256).Hash -ne 'E7A83173537EB74CCB2C71E39176A763E6E0F63A9512F4C58B5ECDE15577EF3B' -or $stores.Count -ne 2 -or $stores[0] -ne 1 -or $stores[1] -ne 1 -or $kermariaBefore.Count -ne 0) { throw 'C2 root-device precondition failed' }
        $ErrorActionPreference = 'Continue'
        $output = (& $tool /add /bus ROOT /hardwareid 'ROOT\KERMARIAVPNLAB' /wait 10000 2>&1 | Out-String)
        $exitCode = $LASTEXITCODE
        $ErrorActionPreference = 'Stop'
        $after = @(Get-PnpDevice | Where-Object InstanceId -like 'ROOT\DEVGEN*' | Select-Object InstanceId,Status,FriendlyName)
        $new = @($after | Where-Object { $_.InstanceId -notin @($before | Select-Object -ExpandProperty InstanceId) })
        $newWithHardwareId = foreach ($device in $new) {
            $ids = @(Get-PnpDeviceProperty -InstanceId $device.InstanceId -KeyName 'DEVPKEY_Device_HardwareIds' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Data)
            [pscustomobject]@{ InstanceId = $device.InstanceId; Status = $device.Status; FriendlyName = $device.FriendlyName; HardwareIds = $ids }
        }
        [pscustomobject]@{
            Utc = [DateTime]::UtcNow.ToString('o'); Computer = $env:COMPUTERNAME; ToolSHA256 = $hash; ToolAuthenticode = $signature
            Command = 'devgen.exe /add /bus ROOT /hardwareid ROOT\KERMARIAVPNLAB /wait 10000'; ExitCode = $exitCode; Output = $output
            DevgenBefore = $before; DevgenAfter = $after; NewDevices = @($newWithHardwareId)
            PnpDriverInstallAttempted = $false
        }
    }
}
$result | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $PSScriptRoot 'c2-root-device.json') -Encoding utf8
if ($result.ExitCode -ne 0 -or @($result.NewDevices).Count -ne 1 -or 'ROOT\KERMARIAVPNLAB' -notin @($result.NewDevices[0].HardwareIds)) { throw 'C2 root device creation not qualified' }
$result | Select-Object Utc,Computer,Command,ExitCode,Output,NewDevices,PnpDriverInstallAttempted | ConvertTo-Json -Depth 6
