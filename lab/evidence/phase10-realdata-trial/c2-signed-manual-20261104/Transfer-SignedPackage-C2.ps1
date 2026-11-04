$ErrorActionPreference = 'Stop'
$base = $PSScriptRoot
$proof = Get-Content -LiteralPath (Join-Path $base 'signed-package-readonly.json') -Raw | ConvertFrom-Json -AsHashtable
$expected = @{}
foreach ($item in $proof.Files) { $expected[$item.Name] = $item.SHA256 }
$expected['C2-LAB-signing-public.cer'] = $proof.PublicCertificateSHA256
$publicPath = Join-Path $base 'C2-LAB-signing-public.cer'
$publicCert = [Security.Cryptography.X509Certificates.X509Certificate2]::new($publicPath)
if ($publicCert.Thumbprint -ne '2703A88BAE3B08D14161EF48D818B35186D0630B' -or $publicCert.HasPrivateKey) { throw 'Public certificate mismatch' }
if ((Get-FileHash -LiteralPath $publicPath -Algorithm SHA256).Hash -ne $expected['C2-LAB-signing-public.cer']) { throw 'Public certificate hash mismatch' }

$wdkCred = Import-Clixml 'C:\Users\zhounsah\AppData\Local\KermariaVPN\KVPBuild.cred.xml'
$wdkId = [guid]'e44d8b9f-0649-47e4-be63-065f9a761631'
$payload = Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $wdkCred,$wdkId,$expected -ScriptBlock {
    param($wdkCred,$wdkId,$expected)
    $vm = Get-VM -Id $wdkId
    if ($vm.Name -ne 'KVP-WDK-BUILD-LAB' -or $vm.State -ne 'Running') { throw 'WDK identity/state mismatch' }
    Invoke-Command -VMId $wdkId -Credential $wdkCred -ArgumentList $expected -ScriptBlock {
        param($expected)
        $dir = 'C:\LAB_ONLY\C2-25H2-SIGNED'
        foreach ($name in @('KermariaVpnLabDataTrial.inf','KermariaVpnLabDataTrial.sys','kermariavpnlabdatatrial.cat')) {
            $path = Join-Path $dir $name
            if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $expected[$name]) { throw "WDK signed package hash mismatch: $name" }
            [pscustomobject]@{Name=$name;SHA256=$expected[$name];Base64=[Convert]::ToBase64String([IO.File]::ReadAllBytes($path))}
        }
    }
}
if (@($payload).Count -ne 3) { throw 'WDK payload count mismatch' }

$localDir = Join-Path $base 'signed-copy'
if (Test-Path -LiteralPath $localDir) { throw 'Local signed-copy already exists' }
New-Item -ItemType Directory -Path $localDir | Out-Null
foreach ($item in $payload) {
    $path = Join-Path $localDir $item.Name
    [IO.File]::WriteAllBytes($path,[Convert]::FromBase64String($item.Base64))
    if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $expected[$item.Name]) { throw "RDC-07 hash mismatch: $($item.Name)" }
}
Copy-Item -LiteralPath $publicPath -Destination (Join-Path $localDir 'C2-LAB-signing-public.cer')
if ((Get-FileHash -LiteralPath (Join-Path $localDir 'C2-LAB-signing-public.cer') -Algorithm SHA256).Hash -ne $expected['C2-LAB-signing-public.cer']) { throw 'RDC-07 certificate hash mismatch' }

$c2Cred = Import-Clixml 'C:\Users\zhounsah\AppData\Local\KermariaVPN\KVPC2Disposable.cred.xml'
$c2Id = [guid]'69cc8775-23ae-4651-90e7-1804cf8ad68b'
$checkpointId = [guid]'c64ff38c-d29f-41be-8496-582400930922'
$allFiles = @()
foreach ($name in @('KermariaVpnLabDataTrial.inf','KermariaVpnLabDataTrial.sys','kermariavpnlabdatatrial.cat','C2-LAB-signing-public.cer')) {
    $allFiles += [pscustomobject]@{Name=$name;SHA256=$expected[$name];Base64=[Convert]::ToBase64String([IO.File]::ReadAllBytes((Join-Path $localDir $name)))}
}
$filesJson = ConvertTo-Json -InputObject $allFiles -Depth 4 -Compress
$result = Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $c2Cred,$c2Id,$checkpointId,$expected,$filesJson -ScriptBlock {
    param($c2Cred,$c2Id,$checkpointId,$expected,$filesJson)
    $vm = Get-VM -Id $c2Id
    if ($vm.Name -ne 'KVP-P10D-C2-DISPOSABLE-20261104' -or $vm.State -ne 'Running') { throw 'C2 identity/state mismatch' }
    if (-not (Get-VMSnapshot -VM $vm | Where-Object Id -eq $checkpointId)) { throw 'C2 checkpoint missing' }
    $nic = @(Get-VMNetworkAdapter -VM $vm)
    $switch = Get-VMSwitch -Name 'vSwitch-KVP-P10-B'
    if ($nic.Count -ne 1 -or $nic[0].MacAddress -ne '00155D00D44E' -or $nic[0].SwitchName -ne $switch.Name -or $switch.Id -ne [guid]'f0e42b40-096d-4807-aa63-e3dc077f5a96' -or $switch.SwitchType -ne 'Private') { throw 'C2 network mismatch' }
    Invoke-Command -VMId $c2Id -Credential $c2Cred -ArgumentList $expected,$filesJson -ScriptBlock {
        param($expected,$filesJson)
        $ErrorActionPreference = 'Stop'
        $target = 'C:\LAB_ONLY\C2-25H2-SIGNED-20261104'
        if (Test-Path -LiteralPath $target) { throw 'C2 signed stage already exists' }
        $items = @($filesJson | ConvertFrom-Json)
        if ($items.Count -eq 1 -and $items[0] -is [array]) { $items = @($items[0]) }
        if ($items.Count -ne 4) { throw 'C2 payload count mismatch' }
        if (@(Get-PnpDevice | Where-Object { $_.FriendlyName -like '*Kermaria*' -or $_.InstanceId -like 'ROOT\KERMARIAVPNLAB*' }).Count -ne 0) { throw 'Unexpected preexisting Kermaria PnP' }
        New-Item -ItemType Directory -Path $target | Out-Null
        foreach ($item in $items) {
            if ($item.Name -notin $expected.Keys) { throw 'Unexpected staged file' }
            [IO.File]::WriteAllBytes((Join-Path $target $item.Name),[Convert]::FromBase64String($item.Base64))
        }
        $verified = foreach ($name in ($expected.Keys | Sort-Object)) {
            $path = Join-Path $target $name
            $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
            if ($hash -ne $expected[$name]) { throw "C2 signed stage hash mismatch: $name" }
            [pscustomobject]@{Name=$name;Length=(Get-Item -LiteralPath $path).Length;SHA256=$hash;Authenticode=(Get-AuthenticodeSignature -LiteralPath $path).Status.ToString()}
        }
        $cert = [Security.Cryptography.X509Certificates.X509Certificate2]::new((Join-Path $target 'C2-LAB-signing-public.cer'))
        if ($cert.Thumbprint -ne '2703A88BAE3B08D14161EF48D818B35186D0630B' -or $cert.HasPrivateKey) { throw 'C2 public certificate mismatch' }
        [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');Computer=$env:COMPUTERNAME;Target=$target;Files=$verified;SignerThumbprint=$cert.Thumbprint;PublicOnly=(-not $cert.HasPrivateKey);DriverInstallAttempted=$false;KermariaPnpCount=0}
    }
}
$result | ConvertTo-Json -Depth 7 | Set-Content -LiteralPath (Join-Path $base 'transfer-to-c2.json') -Encoding utf8
$result | Select-Object Utc,Computer,Target,SignerThumbprint,PublicOnly,DriverInstallAttempted,KermariaPnpCount,Files | ConvertTo-Json -Depth 5
