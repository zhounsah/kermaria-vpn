$ErrorActionPreference = 'Stop'
$source = Join-Path $PSScriptRoot '..\c2-signed-manual-20261104\signed-copy'
$expected = @{
    'KermariaVpnLabDataTrial.inf' = '1A9D9C37F60D5677C9468BF9AC6E0117EEF9E7FD25528BEA2FE23D05279EADE1'
    'KermariaVpnLabDataTrial.sys' = '99BA3F191D22E902A649D56FBB47F3EB6626CA6337A6B91FEC60513BCC97E267'
    'kermariavpnlabdatatrial.cat' = 'E7A83173537EB74CCB2C71E39176A763E6E0F63A9512F4C58B5ECDE15577EF3B'
    'C2-LAB-signing-public.cer' = '10FD617981418E42CCB02854EC4D9681A1E7DD9AFFBDF505E4623830C69DC384'
}
$files = foreach ($name in $expected.Keys) {
    $path = Join-Path $source $name
    if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $expected[$name]) { throw "Local signed package mismatch: $name" }
    [pscustomobject]@{ Name = $name; SHA256 = $expected[$name]; Base64 = [Convert]::ToBase64String([IO.File]::ReadAllBytes($path)) }
}
$publicCert = [Security.Cryptography.X509Certificates.X509Certificate2]::new((Join-Path $source 'C2-LAB-signing-public.cer'))
if ($publicCert.Thumbprint -ne '2703A88BAE3B08D14161EF48D818B35186D0630B' -or $publicCert.HasPrivateKey) { throw 'Public certificate mismatch' }
$filesJson = ConvertTo-Json -InputObject @($files) -Depth 4 -Compress
$credential = Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPC2Disposable.cred.xml')
$result = Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $credential,$filesJson,$expected -ScriptBlock {
    param($credential,$filesJson,$expected)
    $ErrorActionPreference = 'Stop'
    $id = [guid]'69cc8775-23ae-4651-90e7-1804cf8ad68b'
    $vm = Get-VM -Id $id
    $snap = @(Get-VMSnapshot -VM $vm | Where-Object Id -eq ([guid]'c64ff38c-d29f-41be-8496-582400930922'))
    $nic = @(Get-VMNetworkAdapter -VM $vm)
    $switch = Get-VMSwitch -Id ([guid]'f0e42b40-096d-4807-aa63-e3dc077f5a96')
    if ($vm.Name -ne 'KVP-P10D-C2-DISPOSABLE-20261104' -or $vm.State -ne 'Running' -or $snap.Count -ne 1 -or $nic.Count -ne 1 -or $nic[0].MacAddress -ne '00155D00D44E' -or $nic[0].SwitchId -ne $switch.Id -or $switch.SwitchType -ne 'Private') { throw 'C2 identity/isolation mismatch' }
    Invoke-Command -VMId $id -Credential $credential -ArgumentList $filesJson,$expected -ScriptBlock {
        param($filesJson,$expected)
        $ErrorActionPreference = 'Stop'
        if ($env:COMPUTERNAME -ne 'KVP-P10D-C2' -or (Confirm-SecureBootUEFI)) { throw 'C2 guest/test-mode mismatch' }
        $target = 'C:\LAB_ONLY\C2-25H2-SIGNED-20261104'
        if (Test-Path -LiteralPath $target) { throw 'Signed stage already exists' }
        if (@(Get-PnpDevice | Where-Object { $_.FriendlyName -like '*Kermaria*' -or $_.InstanceId -like 'ROOT\DEVGEN*' }).Count -ne 0) { throw 'Unexpected PnP device before restage' }
        $items = @($filesJson | ConvertFrom-Json)
        if ($items.Count -eq 1 -and $items[0] -is [array]) { $items = @($items[0]) }
        if ($items.Count -ne 4) { throw 'Payload count mismatch' }
        New-Item -ItemType Directory -Path $target -ErrorAction Stop | Out-Null
        foreach ($item in $items) { [IO.File]::WriteAllBytes((Join-Path $target $item.Name),[Convert]::FromBase64String($item.Base64)) }
        $verified = foreach ($name in $expected.Keys) {
            $path = Join-Path $target $name
            $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
            if ($hash -ne $expected[$name]) { throw "C2 restaged file mismatch: $name" }
            [pscustomobject]@{ Name = $name; Length = (Get-Item -LiteralPath $path).Length; SHA256 = $hash }
        }
        $cert = [Security.Cryptography.X509Certificates.X509Certificate2]::new((Join-Path $target 'C2-LAB-signing-public.cer'))
        if ($cert.Thumbprint -ne '2703A88BAE3B08D14161EF48D818B35186D0630B' -or $cert.HasPrivateKey) { throw 'C2 public certificate mismatch' }
        [pscustomobject]@{ Utc = [DateTime]::UtcNow.ToString('o'); Computer = $env:COMPUTERNAME; Target = $target; Files = @($verified); CertificateThumbprint = $cert.Thumbprint; PublicOnly = (-not $cert.HasPrivateKey); DriverInstallAttempted = $false }
    }
}
$result | ConvertTo-Json -Depth 7 | Set-Content -LiteralPath (Join-Path $PSScriptRoot 'signed-package-restaged.json') -Encoding utf8
$result | Select-Object Utc,Computer,Target,Files,CertificateThumbprint,PublicOnly,DriverInstallAttempted | ConvertTo-Json -Depth 5
