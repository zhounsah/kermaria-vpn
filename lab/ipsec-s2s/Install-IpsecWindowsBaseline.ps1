[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -cne 'KERMARIA-SRV-01') { throw 'WRONG_HYPERV_HOST' }
$root = 'F:\KermariaVPN\VM\IPSEC-S2S-20261202'
$vm = Get-VM -Id '85e509cf-fc64-42de-92bd-f7aa3da20516'
if ($vm.Name -cne 'KVP-IPSEC-S2S-WINDOWS' -or $vm.State -ne 'Running') { throw 'VM_SCOPE_MISMATCH' }
$baseline = Get-Content -LiteralPath (Join-Path $root 'windows-baseline.json') -Raw | ConvertFrom-Json
if ($baseline.vmId -ne $vm.Id -or $baseline.checkpoint -cne 'IPSEC-S2S-WINDOWS-CLEAN' -or @(Get-VMSnapshot -VM $vm -Name $baseline.checkpoint | Where-Object Id -eq $baseline.checkpointId).Count -ne 1) { throw 'CLEAN_CHECKPOINT_UNCONFIRMED' }
$file = 'Kermaria-VPN-Server-1.0.54-x64.msi'
$expected = '1D2B774034F3442A724ABA9650EC52AD27093E2F6B1E24BD15AAF1FFF300844C'
if ((Get-FileHash -LiteralPath (Join-Path $root $file)).Hash -cne $expected) { throw 'MSI_HASH_MISMATCH' }
$credential = Import-Clixml -LiteralPath (Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KermariaQualification-IPsec-S2S\Server.cred.xml')
$session = New-PSSession -VMId $vm.Id -Credential $credential
try {
    $guestRoot = 'C:\KVP-IPSEC-S2S-LAB'
    foreach ($name in @($file,'lab-signing-root.cer')) {
        $target = Join-Path $guestRoot $name
        if (Invoke-Command -Session $session -ArgumentList $target -ScriptBlock {param($p) Test-Path -LiteralPath $p}) { throw 'GUEST_INSTALL_FILE_EXISTS' }
        Copy-Item -LiteralPath (Join-Path $root $name) -Destination $target -ToSession $session
    }
    $result = Invoke-Command -Session $session -ArgumentList $guestRoot,$file,$expected -ScriptBlock {
        param($path,$file,$expected)
        $ErrorActionPreference = 'Stop'
        if ($env:COMPUTERNAME -cne 'KVP-S2S-WIN' -or (Get-CimInstance Win32_ComputerSystem).PartOfDomain -or -not (Confirm-SecureBootUEFI)) { throw 'GUEST_SCOPE_MISMATCH' }
        if (@(Get-Service -Name 'KermariaVpn*' -ErrorAction SilentlyContinue).Count) { throw 'PRODUCT_ALREADY_PRESENT' }
        $msi = Join-Path $path $file
        if ((Get-FileHash -LiteralPath $msi).Hash -cne $expected) { throw 'GUEST_MSI_HASH_MISMATCH' }
        $rootCert = Join-Path $path 'lab-signing-root.cer'
        $certificate = [Security.Cryptography.X509Certificates.X509Certificate2]::new($rootCert)
        if ($certificate.HasPrivateKey -or $certificate.Thumbprint -cne '60AB363ABA5E763DE4B4FB7C5695A09C08660E5B') { throw 'SIGNING_ROOT_MISMATCH' }
        Import-Certificate -FilePath $rootCert -CertStoreLocation 'Cert:\LocalMachine\Root' | Out-Null
        $signature = Get-AuthenticodeSignature -LiteralPath $msi
        if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Thumbprint -cne '77931DA59EA5084AA8538C084B816C2CBFEEA034') { throw 'MSI_SIGNATURE_INVALID' }
        $log = Join-Path $path 'msiexec-server-1.0.54.log'
        if (Test-Path -LiteralPath $log) { throw 'MSI_LOG_EXISTS' }
        $process = Start-Process -FilePath "$env:SystemRoot\system32\msiexec.exe" -ArgumentList @('/i',"`"$msi`"",'/qn','/norestart','/l*v',"`"$log`"") -WindowStyle Hidden -Wait -PassThru
        $entries = @(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue | Where-Object { $_.Publisher -eq 'Kermaria' -and $_.DisplayVersion -eq '1.0.54' } | Select-Object DisplayName,DisplayVersion)
        if ($process.ExitCode -notin @(0,3010) -or $entries.Count -ne 1) { throw "MSI_INSTALL_FAILED_$($process.ExitCode)" }
        [pscustomobject]@{computer=$env:COMPUTERNAME;version='1.0.54';sha256=$expected;signature=$signature.Status.ToString();exitCode=$process.ExitCode;installed=$entries;services=@(Get-Service 'KermariaVpn*' -ErrorAction SilentlyContinue | Select-Object Name,Status);utc=[datetime]::UtcNow.ToString('o')}
    }
    $result | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $root 'windows-msi-baseline.json') -Encoding UTF8
} finally { Remove-PSSession $session }
