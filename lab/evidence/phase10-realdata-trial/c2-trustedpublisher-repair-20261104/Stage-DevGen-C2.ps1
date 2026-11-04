$ErrorActionPreference = 'Stop'
$buildCredential = Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPBuild.cred.xml')
$c2Credential = Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPC2Disposable.cred.xml')
$expectedHash = 'AD37B38853566B750BF4B6CB21EEFE771E567E6CDB9C7A79C716A0E64BD23170'
$wdkId = [guid]'e44d8b9f-0649-47e4-be63-065f9a761631'
$c2Id = [guid]'69cc8775-23ae-4651-90e7-1804cf8ad68b'
$checkpointId = [guid]'c64ff38c-d29f-41be-8496-582400930922'
$payload = Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $buildCredential,$wdkId,$expectedHash -ScriptBlock {
    param($buildCredential,$wdkId,$expectedHash)
    $ErrorActionPreference = 'Stop'
    $vm = Get-VM -Id $wdkId
    if ($vm.Name -ne 'KVP-WDK-BUILD-LAB' -or $vm.State -ne 'Running') { throw 'WDK VM identity mismatch' }
    Invoke-Command -VMId $wdkId -Credential $buildCredential -ArgumentList $expectedHash -ScriptBlock {
        param($expectedHash)
        $ErrorActionPreference = 'Stop'
        $path = 'D:\Program Files\Windows Kits\10\Tools\10.0.26100.0\x64\devgen.exe'
        if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $expectedHash -or (Get-AuthenticodeSignature -LiteralPath $path).Status -ne 'Valid') { throw 'WDK DevGen mismatch' }
        [pscustomobject]@{ SHA256 = $expectedHash; Length = (Get-Item -LiteralPath $path).Length; Base64 = [Convert]::ToBase64String([IO.File]::ReadAllBytes($path)) }
    }
}
$result = Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $c2Credential,$c2Id,$checkpointId,$expectedHash,$payload.Base64 -ScriptBlock {
    param($c2Credential,$c2Id,$checkpointId,$expectedHash,$base64)
    $ErrorActionPreference = 'Stop'
    $vm = Get-VM -Id $c2Id
    $snapshot = @(Get-VMSnapshot -VM $vm | Where-Object Id -eq $checkpointId)
    $nic = @(Get-VMNetworkAdapter -VM $vm)
    $switch = Get-VMSwitch -Id ([guid]'f0e42b40-096d-4807-aa63-e3dc077f5a96')
    if ($vm.Name -ne 'KVP-P10D-C2-DISPOSABLE-20261104' -or $vm.State -ne 'Running' -or $snapshot.Count -ne 1 -or $nic.Count -ne 1 -or $nic[0].MacAddress -ne '00155D00D44E' -or $nic[0].SwitchId -ne $switch.Id -or $switch.SwitchType -ne 'Private') { throw 'C2 identity/isolation mismatch' }
    Invoke-Command -VMId $c2Id -Credential $c2Credential -ArgumentList $expectedHash,$base64 -ScriptBlock {
        param($expectedHash,$base64)
        $ErrorActionPreference = 'Stop'
        if ($env:COMPUTERNAME -ne 'KVP-P10D-C2') { throw 'Guest identity mismatch' }
        $directory = 'C:\LAB_ONLY\C2-DevGen-20261104'
        if (Test-Path -LiteralPath $directory) { throw 'DevGen staging directory already exists' }
        $cert = @(Get-ChildItem Cert:\LocalMachine\TrustedPublisher | Where-Object Thumbprint -eq '2703A88BAE3B08D14161EF48D818B35186D0630B')
        if ($cert.Count -ne 1 -or $cert[0].HasPrivateKey -or (Confirm-SecureBootUEFI) -or @(Get-PnpDevice | Where-Object { $_.FriendlyName -like '*Kermaria*' -or $_.InstanceId -like 'ROOT\KERMARIAVPNLAB*' }).Count -ne 0) { throw 'DevGen stage precondition failed' }
        New-Item -ItemType Directory -Path $directory -ErrorAction Stop | Out-Null
        $path = Join-Path $directory 'devgen.exe'
        [IO.File]::WriteAllBytes($path,[Convert]::FromBase64String($base64))
        $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
        $status = (Get-AuthenticodeSignature -LiteralPath $path).Status.ToString()
        if ($hash -ne $expectedHash -or $status -ne 'Valid') { throw 'C2 DevGen verification failed' }
        [pscustomobject]@{ Utc = [DateTime]::UtcNow.ToString('o'); Computer = $env:COMPUTERNAME; Path = $path; Length = (Get-Item -LiteralPath $path).Length; SHA256 = $hash; Authenticode = $status; PnPChangeAttempted = $false }
    }
}
$result | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $PSScriptRoot 'devgen-staged.json') -Encoding utf8
$result | Select-Object Utc,Computer,Path,Length,SHA256,Authenticode,PnPChangeAttempted | ConvertTo-Json
