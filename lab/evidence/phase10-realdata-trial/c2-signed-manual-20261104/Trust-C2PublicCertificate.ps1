$ErrorActionPreference = 'Stop'
$cred = Import-Clixml 'C:\Users\zhounsah\AppData\Local\KermariaVPN\KVPC2Disposable.cred.xml'
$id = [guid]'69cc8775-23ae-4651-90e7-1804cf8ad68b'
$checkpoint = [guid]'c64ff38c-d29f-41be-8496-582400930922'
$expected = @{
    'KermariaVpnLabDataTrial.inf'='1A9D9C37F60D5677C9468BF9AC6E0117EEF9E7FD25528BEA2FE23D05279EADE1'
    'KermariaVpnLabDataTrial.sys'='99BA3F191D22E902A649D56FBB47F3EB6626CA6337A6B91FEC60513BCC97E267'
    'kermariavpnlabdatatrial.cat'='E7A83173537EB74CCB2C71E39176A763E6E0F63A9512F4C58B5ECDE15577EF3B'
    'C2-LAB-signing-public.cer'='10FD617981418E42CCB02854EC4D9681A1E7DD9AFFBDF505E4623830C69DC384'
}
$result = Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $cred,$id,$checkpoint,$expected -ScriptBlock {
    param($cred,$id,$checkpoint,$expected)
    $ErrorActionPreference = 'Stop'
    $vm = Get-VM -Id $id
    if ($vm.Name -ne 'KVP-P10D-C2-DISPOSABLE-20261104' -or $vm.State -ne 'Running') { throw 'C2 identity/state mismatch' }
    if (-not (Get-VMSnapshot -VM $vm | Where-Object Id -eq $checkpoint)) { throw 'C2 checkpoint missing' }
    $nic = @(Get-VMNetworkAdapter -VM $vm)
    if ($nic.Count -ne 1 -or $nic[0].MacAddress -ne '00155D00D44E' -or $nic[0].SwitchName -ne 'vSwitch-KVP-P10-B') { throw 'C2 NIC mismatch' }
    Invoke-Command -VMId $id -Credential $cred -ArgumentList $expected -ScriptBlock {
        param($expected)
        $ErrorActionPreference = 'Stop'
        $dir='C:\LAB_ONLY\C2-25H2-SIGNED-20261104'
        foreach($name in $expected.Keys) {
            $path=Join-Path $dir $name
            if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $expected[$name]) { throw "C2 staged hash mismatch: $name" }
        }
        $certPath=Join-Path $dir 'C2-LAB-signing-public.cer'
        $cert=[Security.Cryptography.X509Certificates.X509Certificate2]::new($certPath)
        $thumb='2703A88BAE3B08D14161EF48D818B35186D0630B'
        if ($cert.Thumbprint -ne $thumb -or $cert.HasPrivateKey) { throw 'C2 public cert mismatch' }
        $before=@()
        foreach($location in @('Cert:\LocalMachine\Root','Cert:\LocalMachine\TrustedPublisher')) {
            $match=@(Get-ChildItem $location | Where-Object Thumbprint -eq $thumb)
            if($match.Count -gt 1) { throw "Duplicate trust cert: $location" }
            $before += [pscustomobject]@{Store=$location;Present=($match.Count -eq 1)}
        }
        $pnpBefore=@(Get-PnpDevice | Where-Object { $_.FriendlyName -like '*Kermaria*' -or $_.InstanceId -like 'ROOT\KERMARIAVPNLAB*' })
        if($pnpBefore.Count -ne 0) { throw 'Unexpected Kermaria PnP before trust' }
        foreach($entry in $before) {
            if(-not $entry.Present) {
                $import=Import-Certificate -FilePath $certPath -CertStoreLocation $entry.Store
                if($import.Thumbprint -ne $thumb) { throw "Import mismatch: $($entry.Store)" }
            }
        }
        $after=@()
        foreach($location in @('Cert:\LocalMachine\Root','Cert:\LocalMachine\TrustedPublisher')) {
            $match=@(Get-ChildItem $location | Where-Object Thumbprint -eq $thumb)
            if($match.Count -ne 1 -or $match[0].HasPrivateKey -or [Convert]::ToBase64String($match[0].RawData) -ne [Convert]::ToBase64String($cert.RawData)) { throw "Post-trust mismatch: $location" }
            $after += [pscustomobject]@{Store=$location;Thumbprint=$match[0].Thumbprint;PublicOnly=(-not $match[0].HasPrivateKey)}
        }
        $cat=Join-Path $dir 'kermariavpnlabdatatrial.cat'
        $catSig=Get-AuthenticodeSignature -LiteralPath $cat
        $chain=[Security.Cryptography.X509Certificates.X509Chain]::new()
        $chainOk=$chain.Build($cert)
        $chainStatuses=@($chain.ChainStatus | ForEach-Object { $_.Status.ToString() })
        $pnpAfter=@(Get-PnpDevice | Where-Object { $_.FriendlyName -like '*Kermaria*' -or $_.InstanceId -like 'ROOT\KERMARIAVPNLAB*' })
        [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');Computer=$env:COMPUTERNAME;SignerThumbprint=$thumb;Before=$before;After=$after;ChainBuild=$chainOk;ChainStatuses=$chainStatuses;CatalogAuthenticode=$catSig.Status.ToString();CatalogSigner=if($catSig.SignerCertificate){$catSig.SignerCertificate.Thumbprint}else{$null};KermariaPnpBefore=$pnpBefore.Count;KermariaPnpAfter=$pnpAfter.Count;DriverInstallAttempted=$false}
    }
}
$result | ConvertTo-Json -Depth 7 | Set-Content -LiteralPath (Join-Path $PSScriptRoot 'c2-trust-result.json') -Encoding utf8
$result | Select-Object Utc,Computer,SignerThumbprint,Before,After,ChainBuild,ChainStatuses,CatalogAuthenticode,CatalogSigner,KermariaPnpAfter | ConvertTo-Json -Depth 6
