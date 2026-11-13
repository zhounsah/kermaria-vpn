$ErrorActionPreference = 'Stop'
$credential = Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPC2Disposable.cred.xml')
$result = Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $credential -ScriptBlock {
    param($credential)
    $ErrorActionPreference = 'Stop'
    $vmId = [guid]'69cc8775-23ae-4651-90e7-1804cf8ad68b'
    $checkpointId = [guid]'c64ff38c-d29f-41be-8496-582400930922'
    $vm = Get-VM -Id $vmId
    $snapshot = @(Get-VMSnapshot -VM $vm | Where-Object Id -eq $checkpointId)
    $nic = @(Get-VMNetworkAdapter -VM $vm)
    $switch = Get-VMSwitch -Id ([guid]'f0e42b40-096d-4807-aa63-e3dc077f5a96')
    if ($vm.Name -ne 'KVP-P10D-C2-DISPOSABLE-20261104' -or $vm.State -ne 'Running' -or $snapshot.Count -ne 1 -or $nic.Count -ne 1 -or $nic[0].MacAddress -ne '00155D00D44E' -or $nic[0].SwitchId -ne $switch.Id -or $switch.SwitchType -ne 'Private') { throw 'C2 identity/isolation guard failed' }
    Invoke-Command -VMId $vmId -Credential $credential -ScriptBlock {
        $ErrorActionPreference = 'Stop'
        if ($env:COMPUTERNAME -ne 'KVP-P10D-C2') { throw 'C2 guest identity mismatch' }
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $admin = ([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        $parent = 'HKLM:\SOFTWARE\Microsoft\SystemCertificates'
        $target = Join-Path $parent 'TrustedPublisher'
        $thumbprint = '2703A88BAE3B08D14161EF48D818B35186D0630B'
        $certPath = 'C:\LAB_ONLY\C2-25H2-SIGNED-20261104\C2-LAB-signing-public.cer'
        $cert = [Security.Cryptography.X509Certificates.X509Certificate2]::new($certPath)
        $root = @(Get-ChildItem Cert:\LocalMachine\Root | Where-Object Thumbprint -eq $thumbprint)
        $publisher = @(Get-ChildItem Cert:\LocalMachine\TrustedPublisher | Where-Object Thumbprint -eq $thumbprint)
        $bcd = (& bcdedit.exe /enum '{current}' 2>&1 | Out-String)
        $bcdCode = $LASTEXITCODE
        $pnpCount = @(Get-PnpDevice | Where-Object { $_.FriendlyName -like '*Kermaria*' -or $_.InstanceId -like 'ROOT\KERMARIAVPNLAB*' }).Count
        if (-not $admin -or -not (Test-Path -LiteralPath $parent) -or (Test-Path -LiteralPath $target) -or $root.Count -ne 1 -or $root[0].HasPrivateKey -or $publisher.Count -ne 0 -or $cert.Thumbprint -ne $thumbprint -or $cert.HasPrivateKey -or (Get-FileHash -LiteralPath $certPath -Algorithm SHA256).Hash -ne '10FD617981418E42CCB02854EC4D9681A1E7DD9AFFBDF505E4623830C69DC384' -or (Confirm-SecureBootUEFI) -or $bcdCode -ne 0 -or $bcd -notmatch '(?im)^\s*testsigning\s+(yes|oui)\s*$' -or $pnpCount -ne 0) { throw 'TrustedPublisher parent repair precondition failed' }
        $created = New-Item -Path $target -ErrorAction Stop
        $existsAfter = Test-Path -LiteralPath $target
        $rootAfter = @(Get-ChildItem Cert:\LocalMachine\Root | Where-Object Thumbprint -eq $thumbprint)
        $publisherAfter = @(Get-ChildItem Cert:\LocalMachine\TrustedPublisher | Where-Object Thumbprint -eq $thumbprint)
        [pscustomobject]@{
            Utc = [DateTime]::UtcNow.ToString('o'); Computer = $env:COMPUTERNAME; Path = $target
            ExistedBefore = $false; ExistsAfter = $existsAfter; CreatedName = $created.PSChildName
            RootCount = $rootAfter.Count; TrustedPublisherCount = $publisherAfter.Count
            CertificateSHA256 = (Get-FileHash -LiteralPath $certPath -Algorithm SHA256).Hash
            SecureBoot = Confirm-SecureBootUEFI; TestSigningBcd = ($bcd -match '(?im)^\s*testsigning\s+(yes|oui)\s*$'); KermariaPnpCount = $pnpCount
        }
    }
}
$result | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $PSScriptRoot 'parent-created.json') -Encoding utf8
if (-not $result.ExistsAfter -or $result.RootCount -ne 1 -or $result.TrustedPublisherCount -ne 0) { throw 'TrustedPublisher parent repair verification failed' }
$result | Select-Object Utc,Computer,Path,ExistedBefore,ExistsAfter,RootCount,TrustedPublisherCount,TestSigningBcd,KermariaPnpCount | ConvertTo-Json -Depth 4
