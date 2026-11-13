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
    $guest = Invoke-Command -VMId $vmId -Credential $credential -ScriptBlock {
        $ErrorActionPreference = 'Stop'
        if ($env:COMPUTERNAME -ne 'KVP-P10D-C2') { throw 'Guest identity mismatch' }
        $paths = @(
            'HKLM:\SOFTWARE\Microsoft\SystemCertificates',
            'HKLM:\SOFTWARE\Microsoft\SystemCertificates\TrustedPublisher',
            'HKLM:\SOFTWARE\Microsoft\SystemCertificates\TrustedPublisher\Certificates',
            'HKLM:\SOFTWARE\Policies\Microsoft\SystemCertificates',
            'HKLM:\SOFTWARE\Policies\Microsoft\SystemCertificates\TrustedPublisher',
            'HKLM:\SOFTWARE\Microsoft\EnterpriseCertificates\TrustedPublisher'
        )
        $keys = foreach ($path in $paths) {
            $exists = Test-Path -LiteralPath $path
            $owner = $null; $sddl = $null; $aclError = $null; $children = @()
            if ($exists) {
                try {
                    $acl = Get-Acl -LiteralPath $path -ErrorAction Stop
                    $owner = $acl.Owner
                    $sddl = $acl.Sddl
                } catch { $aclError = $_.Exception.Message }
                try { $children = @(Get-ChildItem -LiteralPath $path -ErrorAction Stop | Select-Object -ExpandProperty PSChildName) } catch { }
            }
            [pscustomobject]@{ Path = $path; Exists = $exists; Owner = $owner; Sddl = $sddl; AclError = $aclError; Children = $children }
        }
        $thumbprint = '2703A88BAE3B08D14161EF48D818B35186D0630B'
        $stores = foreach ($store in 'Root','TrustedPublisher','My') {
            $certs = @(Get-ChildItem -Path "Cert:\LocalMachine\$store" | Where-Object Thumbprint -eq $thumbprint)
            [pscustomobject]@{ Store = $store; Count = $certs.Count; PublicOnly = ($certs.Count -eq 1 -and -not $certs[0].HasPrivateKey) }
        }
        $certPath = 'C:\LAB_ONLY\C2-25H2-SIGNED-20261104\C2-LAB-signing-public.cer'
        [pscustomobject]@{
            Utc = [DateTime]::UtcNow.ToString('o'); Computer = $env:COMPUTERNAME
            User = [Security.Principal.WindowsIdentity]::GetCurrent().Name
            IsAdmin = ([Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
            Keys = @($keys); Stores = @($stores)
            CertificateFileHash = if (Test-Path -LiteralPath $certPath) { (Get-FileHash -LiteralPath $certPath -Algorithm SHA256).Hash } else { $null }
            SecureBoot = Confirm-SecureBootUEFI
            KermariaPnpCount = @(Get-PnpDevice | Where-Object { $_.FriendlyName -like '*Kermaria*' -or $_.InstanceId -like 'ROOT\KERMARIAVPNLAB*' }).Count
        }
    }
    [pscustomobject]@{ Utc = [DateTime]::UtcNow.ToString('o'); VMId = $vmId; CheckpointId = $checkpointId; SwitchType = $switch.SwitchType.ToString(); Guest = $guest }
}
$result | ConvertTo-Json -Depth 9 | Set-Content -LiteralPath (Join-Path $PSScriptRoot 'parent-before.json') -Encoding utf8
$result.Guest.Keys | Select-Object Path,Exists,Owner,AclError,@{N='ChildCount';E={@($_.Children).Count}} | ConvertTo-Json -Depth 4
