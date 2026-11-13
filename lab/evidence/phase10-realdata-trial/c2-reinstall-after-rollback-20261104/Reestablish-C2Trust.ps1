$ErrorActionPreference = 'Stop'
$credential = Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPC2Disposable.cred.xml')
$result = Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $credential -ScriptBlock {
    param($credential)
    $ErrorActionPreference = 'Stop'
    $id = [guid]'69cc8775-23ae-4651-90e7-1804cf8ad68b'
    $vm = Get-VM -Id $id
    $snap = @(Get-VMSnapshot -VM $vm | Where-Object Id -eq ([guid]'c64ff38c-d29f-41be-8496-582400930922'))
    $nic = @(Get-VMNetworkAdapter -VM $vm)
    $switch = Get-VMSwitch -Id ([guid]'f0e42b40-096d-4807-aa63-e3dc077f5a96')
    if ($vm.Name -ne 'KVP-P10D-C2-DISPOSABLE-20261104' -or $vm.State -ne 'Running' -or $snap.Count -ne 1 -or $nic.Count -ne 1 -or $nic[0].MacAddress -ne '00155D00D44E' -or $nic[0].SwitchId -ne $switch.Id -or $switch.SwitchType -ne 'Private') { throw 'C2 identity/isolation mismatch' }
    Invoke-Command -VMId $id -Credential $credential -ScriptBlock {
        $ErrorActionPreference = 'Stop'
        if ($env:COMPUTERNAME -ne 'KVP-P10D-C2' -or (Confirm-SecureBootUEFI)) { throw 'C2 guest/test-mode mismatch' }
        $dir = 'C:\LAB_ONLY\C2-25H2-SIGNED-20261104'
        $certPath = Join-Path $dir 'C2-LAB-signing-public.cer'
        $catPath = Join-Path $dir 'kermariavpnlabdatatrial.cat'
        $cert = [Security.Cryptography.X509Certificates.X509Certificate2]::new($certPath)
        $thumb = '2703A88BAE3B08D14161EF48D818B35186D0630B'
        $parent = 'HKLM:\SOFTWARE\Microsoft\SystemCertificates\TrustedPublisher'
        $rootBefore = @(Get-ChildItem Cert:\LocalMachine\Root | Where-Object Thumbprint -eq $thumb)
        $publisherBefore = @(Get-ChildItem Cert:\LocalMachine\TrustedPublisher | Where-Object Thumbprint -eq $thumb)
        $bcd = (& bcdedit.exe /enum '{current}' 2>&1 | Out-String)
        $bcdCode = $LASTEXITCODE
        if ($cert.Thumbprint -ne $thumb -or $cert.HasPrivateKey -or (Get-FileHash -LiteralPath $certPath -Algorithm SHA256).Hash -ne '10FD617981418E42CCB02854EC4D9681A1E7DD9AFFBDF505E4623830C69DC384' -or (Get-FileHash -LiteralPath $catPath -Algorithm SHA256).Hash -ne 'E7A83173537EB74CCB2C71E39176A763E6E0F63A9512F4C58B5ECDE15577EF3B' -or $rootBefore.Count -ne 0 -or $publisherBefore.Count -ne 0 -or $bcdCode -ne 0 -or $bcd -notmatch '(?im)^\s*testsigning\s+(yes|oui)\s*$' -or @(Get-PnpDevice | Where-Object { $_.FriendlyName -like '*Kermaria*' -or $_.InstanceId -like 'ROOT\DEVGEN*' }).Count -ne 0) { throw 'Trust reestablishment precondition failed' }
        $rootImport = Import-Certificate -FilePath $certPath -CertStoreLocation 'Cert:\LocalMachine\Root' -ErrorAction Stop
        $parentBefore = Test-Path -LiteralPath $parent
        if (-not $parentBefore) { New-Item -Path $parent -ErrorAction Stop | Out-Null }
        if (-not (Test-Path -LiteralPath $parent)) { throw 'TrustedPublisher parent absent after repair' }
        $publisherImport = Import-Certificate -FilePath $certPath -CertStoreLocation 'Cert:\LocalMachine\TrustedPublisher' -ErrorAction Stop
        $rootAfter = @(Get-ChildItem Cert:\LocalMachine\Root | Where-Object Thumbprint -eq $thumb)
        $publisherAfter = @(Get-ChildItem Cert:\LocalMachine\TrustedPublisher | Where-Object Thumbprint -eq $thumb)
        $cat = Get-AuthenticodeSignature -LiteralPath $catPath
        $chain = [Security.Cryptography.X509Certificates.X509Chain]::new()
        $chainOk = $chain.Build($cert)
        [pscustomobject]@{
            Utc = [DateTime]::UtcNow.ToString('o'); Computer = $env:COMPUTERNAME
            ParentExistedBefore = $parentBefore; ParentExistsAfter = Test-Path -LiteralPath $parent
            RootImportThumbprint = $rootImport.Thumbprint; PublisherImportThumbprint = $publisherImport.Thumbprint
            RootCount = $rootAfter.Count; RootPublicOnly = ($rootAfter.Count -eq 1 -and -not $rootAfter[0].HasPrivateKey)
            PublisherCount = $publisherAfter.Count; PublisherPublicOnly = ($publisherAfter.Count -eq 1 -and -not $publisherAfter[0].HasPrivateKey)
            CatalogStatus = $cat.Status.ToString(); CatalogSigner = $cat.SignerCertificate.Thumbprint
            ChainBuild = $chainOk; ChainStatuses = @($chain.ChainStatus | ForEach-Object { $_.Status.ToString() })
            DriverInstallAttempted = $false
        }
    }
}
$result | ConvertTo-Json -Depth 7 | Set-Content -LiteralPath (Join-Path $PSScriptRoot 'trust-reestablished.json') -Encoding utf8
if ($result.RootImportThumbprint -ne '2703A88BAE3B08D14161EF48D818B35186D0630B' -or $result.PublisherImportThumbprint -ne '2703A88BAE3B08D14161EF48D818B35186D0630B' -or $result.RootCount -ne 1 -or $result.PublisherCount -ne 1 -or -not $result.RootPublicOnly -or -not $result.PublisherPublicOnly -or $result.CatalogStatus -ne 'Valid' -or -not $result.ChainBuild) { throw 'C2 trust reestablishment failed' }
$result | Select-Object Utc,Computer,ParentExistedBefore,ParentExistsAfter,RootCount,RootPublicOnly,PublisherCount,PublisherPublicOnly,CatalogStatus,CatalogSigner,ChainBuild,DriverInstallAttempted | ConvertTo-Json -Depth 5
