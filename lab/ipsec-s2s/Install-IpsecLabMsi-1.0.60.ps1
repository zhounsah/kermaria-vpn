[CmdletBinding()]
param([Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$ExpectedSha256)
$ErrorActionPreference='Stop'
if ($env:COMPUTERNAME -cne 'KERMARIA-SRV-01') { throw 'WRONG_HYPERV_HOST' }
$root='F:\KermariaVPN\VM\IPSEC-S2S-20261202'
$vm=Get-VM -Id '85e509cf-fc64-42de-92bd-f7aa3da20516'
if ($vm.Name -cne 'KVP-IPSEC-S2S-WINDOWS' -or $vm.State -ne 'Running') { throw 'VM_SCOPE_MISMATCH' }
$adapters=@(Get-VMNetworkAdapter -VM $vm)
if($adapters.Count -ne 2 -or @($adapters|Where-Object { (Get-VMSwitch -Id $_.SwitchId).SwitchType -ne 'Private' -or $_.SwitchName -notin @('KVP-IPSEC-S2S-WAN','KVP-IPSEC-S2S-LAN-A') }).Count -or @($adapters.SwitchName|Sort-Object -Unique).Count -ne 2){throw 'NETWORK_SCOPE_MISMATCH'}
if(@(Get-VMSnapshot -VM $vm -Name 'IPSEC-S2S-WINDOWS-CLEAN'|Where-Object Id -eq 'd860b5c2-6a38-4fe7-90d8-f140a698e5e7').Count -ne 1){throw 'CLEAN_CHECKPOINT_UNCONFIRMED'}
if(@(Get-VMSnapshot -VM $vm -Name 'IPSEC-S2S-PRE-UPGRADE-1.0.58'|Where-Object Id -eq '49c3fc71-ae50-48cd-b3de-af4c31fc2efb').Count -ne 1){throw 'UPGRADE_CHECKPOINT_UNCONFIRMED'}
$name='Kermaria-VPN-Server-1.0.60-LAB-IPSEC-ipsec-20261203-02-x64.msi'
$msi=Join-Path $root $name
if((Get-FileHash -LiteralPath $msi).Hash -ine $ExpectedSha256){throw 'HOST_MSI_HASH_MISMATCH'}
$hostSignature=Get-AuthenticodeSignature -LiteralPath $msi
if($hostSignature.Status -ne 'Valid' -or $hostSignature.SignerCertificate.Thumbprint -cne '77931DA59EA5084AA8538C084B816C2CBFEEA034'){throw 'HOST_MSI_SIGNATURE_INVALID'}
$credential=Import-Clixml -LiteralPath (Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KermariaQualification-IPsec-S2S\Server.cred.xml')
$session=New-PSSession -VMId $vm.Id -Credential $credential
try {
    $target=Join-Path 'C:\KVP-IPSEC-S2S-LAB' $name
    if(Invoke-Command -Session $session -ArgumentList $target -ScriptBlock {param($p) Test-Path -LiteralPath $p}){throw 'GUEST_MSI_EXISTS'}
    Copy-Item -LiteralPath $msi -Destination $target -ToSession $session
    $result=Invoke-Command -Session $session -ArgumentList $target,$ExpectedSha256 -ScriptBlock {
        param($path,$expected)
        $ErrorActionPreference='Stop'
        if($env:COMPUTERNAME -cne 'KVP-S2S-WIN' -or (Get-CimInstance Win32_ComputerSystem).PartOfDomain -or -not (Confirm-SecureBootUEFI) -or @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count){throw 'GUEST_SCOPE_MISMATCH'}
        $guard=Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard
        if(2 -notin @($guard.SecurityServicesRunning)){throw 'HVCI_NOT_RUNNING'}
        if((Get-FileHash -LiteralPath $path).Hash -ine $expected){throw 'GUEST_MSI_HASH_MISMATCH'}
        $sig=Get-AuthenticodeSignature -LiteralPath $path
        if($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Thumbprint -cne '77931DA59EA5084AA8538C084B816C2CBFEEA034'){throw 'LAB_MSI_SIGNATURE_INVALID'}
        $chain=[Security.Cryptography.X509Certificates.X509Chain]::new()
        try {
            $chain.ChainPolicy.RevocationMode=[Security.Cryptography.X509Certificates.X509RevocationMode]::Online
            $chain.ChainPolicy.RevocationFlag=[Security.Cryptography.X509Certificates.X509RevocationFlag]::ExcludeRoot
            $chain.ChainPolicy.UrlRetrievalTimeout=[TimeSpan]::FromSeconds(15)
            [void]$chain.ChainPolicy.ApplicationPolicy.Add([Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.3'))
            if(-not $chain.Build($sig.SignerCertificate) -or @($chain.ChainStatus).Count -ne 0){throw 'GUEST_ONLINE_CHAIN_UNCONFIRMED'}
        } finally {$chain.Dispose()}
        $before=@(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue|Where-Object {$_.Publisher -eq 'Kermaria' -and $_.DisplayName -eq 'Kermaria VPN Server'}|Select-Object DisplayVersion)
        if($before.Count -ne 1 -or $before[0].DisplayVersion -cne '1.0.58'){throw 'BASELINE_VERSION_MISMATCH'}
        if(@(Get-CimInstance Win32_Process|Where-Object Name -eq 'Kermaria.SiteIpsec.exe').Count){throw 'SITE_DAEMON_ALREADY_RUNNING'}
        $marker='HKLM:\SOFTWARE\KermariaVPN\Lab'
        if(-not (Test-Path -LiteralPath $marker) -or (Get-ItemProperty -LiteralPath $marker -Name 'IpsecBenchId').IpsecBenchId -cne '85e509cf-fc64-42de-92bd-f7aa3da20516'){throw 'LAB_MARKER_MISMATCH'}
        $log='C:\KVP-IPSEC-S2S-LAB\msiexec-server-1.0.60-lab.log'
        if(Test-Path -LiteralPath $log){throw 'INSTALL_LOG_EXISTS'}
        $process=Start-Process -FilePath "$env:SystemRoot\system32\msiexec.exe" -ArgumentList @('/i',"`"$path`"",'/qn','/norestart','/l*v',"`"$log`"") -WindowStyle Hidden -Wait -PassThru
        $after=@(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue|Where-Object {$_.Publisher -eq 'Kermaria' -and $_.DisplayName -eq 'Kermaria VPN Server'}|Select-Object DisplayVersion)
        [pscustomobject]@{computer=$env:COMPUTERNAME;sha256=$expected;signature=$sig.Status.ToString();exitCode=$process.ExitCode;before=$before;after=$after;services=@(Get-Service 'KermariaVpn*' -ErrorAction SilentlyContinue|Select-Object Name,@{n='State';e={$_.Status.ToString()}});utc=[datetime]::UtcNow.ToString('o')}
    }
    $result|ConvertTo-Json -Depth 6|Set-Content -LiteralPath (Join-Path $root 'windows-msi-lab-1.0.60.json') -Encoding UTF8
    if($result.exitCode -notin @(0,3010) -or @($result.after).Count -ne 1 -or $result.after[0].DisplayVersion -cne '1.0.60'){throw 'LAB_MSI_UPGRADE_UNCONFIRMED'}
} finally {Remove-PSSession $session}
