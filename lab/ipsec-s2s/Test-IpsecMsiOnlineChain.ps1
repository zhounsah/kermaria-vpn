[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
if($env:COMPUTERNAME -cne 'KERMARIA-SRV-01'){throw 'WRONG_HYPERV_HOST'}
$root='F:\KermariaVPN\VM\IPSEC-S2S-20261202';$out=Join-Path $root 'windows-msi-online-chain-1.0.58.json'
if(Test-Path -LiteralPath $out){throw 'RECEIPT_EXISTS'}
$vm=Get-VM -Id '85e509cf-fc64-42de-92bd-f7aa3da20516'
if($vm.Name -cne 'KVP-IPSEC-S2S-WINDOWS' -or $vm.State -ne 'Running'){throw 'VM_SCOPE_MISMATCH'}
$a=@(Get-VMNetworkAdapter -VM $vm)
if($a.Count -ne 2 -or @($a|Where-Object {$_.SwitchName -notin @('KVP-IPSEC-S2S-WAN','KVP-IPSEC-S2S-LAN-A') -or (Get-VMSwitch -Id $_.SwitchId).SwitchType -ne 'Private'}).Count){throw 'NETWORK_SCOPE_MISMATCH'}
$vault=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KermariaQualification-IPsec-S2S';$guest=Import-Clixml -LiteralPath (Join-Path $vault 'Server.cred.xml')
$result=Invoke-Command -VMId $vm.Id -Credential $guest -ScriptBlock {
    $ErrorActionPreference='Stop'
    if($env:COMPUTERNAME -cne 'KVP-S2S-WIN' -or (Get-CimInstance Win32_ComputerSystem).PartOfDomain -or -not (Confirm-SecureBootUEFI) -or @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count){throw 'GUEST_SCOPE_MISMATCH'}
    $guard=Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard
    $path='C:\KVP-IPSEC-S2S-LAB\Kermaria-VPN-Server-1.0.58-LAB-IPSEC-ipsec-20261202-06-x64.msi'
    $hash=(Get-FileHash -LiteralPath $path).Hash;$signature=Get-AuthenticodeSignature -LiteralPath $path
    if($hash -cne 'B24C383FB0D36AC69F681B39986ACB1D28ED34FB5839C0C85324CCB1D27AC398' -or $signature.Status -ne 'Valid' -or $signature.SignerCertificate.Thumbprint -cne '77931DA59EA5084AA8538C084B816C2CBFEEA034'){throw 'MSI_SIGNATURE_INVALID'}
    $chain=[Security.Cryptography.X509Certificates.X509Chain]::new()
    try {
        $chain.ChainPolicy.RevocationMode=[Security.Cryptography.X509Certificates.X509RevocationMode]::Online
        $chain.ChainPolicy.RevocationFlag=[Security.Cryptography.X509Certificates.X509RevocationFlag]::ExcludeRoot
        $chain.ChainPolicy.UrlRetrievalTimeout=[TimeSpan]::FromSeconds(15)
        [void]$chain.ChainPolicy.ApplicationPolicy.Add([Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.3'))
        $valid=$chain.Build($signature.SignerCertificate)
        $elements=@($chain.ChainElements|ForEach-Object {$element=$_;$sha=[Security.Cryptography.SHA256]::Create();try {$digest=([BitConverter]::ToString($sha.ComputeHash($element.Certificate.RawData))).Replace('-','')} finally {$sha.Dispose()};[pscustomobject]@{sha256=$digest;status=@($element.ChainElementStatus|ForEach-Object {$_.Status.ToString()})}})
        [pscustomobject]@{computer=$env:COMPUTERNAME;msiSha256=$hash;authenticode=$signature.Status.ToString();revocationMode='Online';revocationFlag='ExcludeRoot';eku='codeSigning';chainValid=$valid;chainStatus=@($chain.ChainStatus|ForEach-Object {$_.Status.ToString()});elements=$elements;hvciRunning=(2 -in @($guard.SecurityServicesRunning));secureBoot=$true;utc=[datetime]::UtcNow.ToString('o')}
    } finally {$chain.Dispose()}
}
$result|ConvertTo-Json -Depth 6|Set-Content -LiteralPath $out -Encoding UTF8
if(-not $result.chainValid -or @($result.chainStatus).Count -ne 0 -or -not $result.hvciRunning){throw 'ONLINE_CHAIN_UNCONFIRMED'}
