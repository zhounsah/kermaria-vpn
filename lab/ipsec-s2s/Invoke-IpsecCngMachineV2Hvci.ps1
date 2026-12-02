[CmdletBinding()]
param([Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$ExpectedSha256)
$ErrorActionPreference='Stop'
if($env:COMPUTERNAME -cne 'KERMARIA-SRV-01'){throw 'WRONG_HYPERV_HOST'}
$root='F:\KermariaVPN\VM\IPSEC-S2S-20261202'
$vm=Get-VM -Id '85e509cf-fc64-42de-92bd-f7aa3da20516'
if($vm.Name -cne 'KVP-IPSEC-S2S-WINDOWS' -or $vm.State -ne 'Running'){throw 'VM_SCOPE_MISMATCH'}
$adapters=@(Get-VMNetworkAdapter -VM $vm)
if($adapters.Count -ne 2 -or @($adapters|Where-Object {$_.SwitchName -notin @('KVP-IPSEC-S2S-WAN','KVP-IPSEC-S2S-LAN-A') -or (Get-VMSwitch -Id $_.SwitchId).SwitchType -ne 'Private'}).Count){throw 'NETWORK_SCOPE_MISMATCH'}
$source=Join-Path $root 'cng-machine-key-v2-probe-20261202.exe'
$signature=Get-AuthenticodeSignature -LiteralPath $source
if((Get-FileHash -LiteralPath $source).Hash -ine $ExpectedSha256 -or $signature.Status -ne 'Valid' -or $signature.SignerCertificate.Thumbprint -cne '77931DA59EA5084AA8538C084B816C2CBFEEA034'){throw 'SOURCE_NOT_VERIFIED'}
$vault=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KermariaQualification-IPsec-S2S'
$guest=Import-Clixml -LiteralPath (Join-Path $vault 'Server.cred.xml')
$session=New-PSSession -VMId $vm.Id -Credential $guest
try {
    $target='C:\KVP-IPSEC-S2S-LAB\cng-machine-key-v2-hvci.exe'
    if(Invoke-Command -Session $session -ArgumentList $target -ScriptBlock {param($p) Test-Path -LiteralPath $p}){throw 'GUEST_TARGET_EXISTS'}
    Copy-Item -LiteralPath $source -Destination $target -ToSession $session
    $result=Invoke-Command -Session $session -ArgumentList $target,$ExpectedSha256 -ScriptBlock {
        param($path,$expected)
        $ErrorActionPreference='Stop'
        if($env:COMPUTERNAME -cne 'KVP-S2S-WIN' -or (Get-CimInstance Win32_ComputerSystem).PartOfDomain -or -not (Confirm-SecureBootUEFI) -or @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count){throw 'GUEST_SCOPE_MISMATCH'}
        $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
        if(-not ([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'LAB_ADMIN_REQUIRED'}
        $guard=Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard
        if(2 -notin @($guard.SecurityServicesRunning)){throw 'HVCI_NOT_RUNNING'}
        $sig=Get-AuthenticodeSignature -LiteralPath $path
        if((Get-FileHash -LiteralPath $path).Hash -ine $expected -or $sig.Status -ne 'Valid' -or $sig.SignerCertificate.Thumbprint -cne '77931DA59EA5084AA8538C084B816C2CBFEEA034'){throw 'GUEST_ARTIFACT_NOT_VERIFIED'}
        $output=@(& $path 2>&1);$code=$LASTEXITCODE
        [pscustomobject]@{computer=$env:COMPUTERNAME;sha256=$expected;signature=$sig.Status.ToString();exitCode=$code;output=$output;secureBoot=$true;hvciRunning=$true;utc=[datetime]::UtcNow.ToString('o')}
    }
    $receipt=Join-Path $root 'windows-cng-machine-key-v2-hvci-1.0.58.json'
    if(Test-Path -LiteralPath $receipt){throw 'RECEIPT_EXISTS'}
    $result|ConvertTo-Json -Depth 4|Set-Content -LiteralPath $receipt -Encoding UTF8
    if($result.exitCode -ne 0 -or @($result.output|Where-Object {$_ -like 'PASS:*'}).Count -ne 1){throw 'CNG_PROBE_UNCONFIRMED'}
} finally {Remove-PSSession $session}
