param([Parameter(Mandatory)]$Request)
$ErrorActionPreference='Stop'
$ErrorActionPreference='Stop'
if($env:COMPUTERNAME -cne 'KVP-P0-CLONE1'){throw 'Nom Windows clone différent.'}
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
$principal=New-Object Security.Principal.WindowsPrincipal($identity)
$admin=$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$user=Get-LocalUser -Name 'KvpP0Admin' -ErrorAction Stop
$sid=$user.SID.Value;$machineSid=$sid.Substring(0,$sid.LastIndexOf('-'))
$sha=[Security.Cryptography.SHA256]::Create();try{$sidHash=([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($machineSid)))).Replace('-','')}finally{$sha.Dispose()}
$system=Get-CimInstance Win32_ComputerSystem;$tpm=Get-Tpm
$keys=@('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')
$products=@(foreach($key in $keys){if(Test-Path -LiteralPath $key -ErrorAction Stop){Get-ChildItem -LiteralPath $key -ErrorAction Stop|ForEach-Object {Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction Stop}|Where-Object {$_.Publisher -eq 'Kermaria' -or $_.DisplayName -like '*Kermaria*VPN*'}}})
# A related MSI is a maintenance/upgrade case, regardless of display name.
function Assert-Clone19MsiFamilyAbsent([scriptblock]$Query) {
    $results=@(& $Query)
    if($results.Count -ne 1 -or ($results[0] -isnot [uint32] -and $results[0] -isnot [int])){throw 'État de la famille MSI ambigu : opération refusée.'}
    $code=$results[0]
    if($code -eq 0){throw 'Produit MSI de la famille présent : maintenance ou mise à niveau refusée.'}
    if($code -ne 259){throw 'État de la famille MSI inconnu : opération refusée.'}
}
if(-not ('Clone19MsiEnumeration' -as [type])) {
    Add-Type -TypeDefinition @'
using System.Runtime.InteropServices;
using System.Text;
public static class Clone19MsiEnumeration {
    [DllImport("msi.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
    public static extern uint MsiEnumRelatedProductsW(string upgradeCode, uint reserved, uint index, StringBuilder product);
}
'@
}
Assert-Clone19MsiFamilyAbsent { [Clone19MsiEnumeration]::MsiEnumRelatedProductsW('{D708401E-830A-47A6-B8F0-C0B74B3935B4}',0,0,[Text.StringBuilder]::new(39)) }
$services=@(Get-CimInstance Win32_Service -Filter "Name LIKE 'KermariaVpn%'" -ErrorAction Stop)
[pscustomobject]@{computer=$env:COMPUTERNAME;domain=$system.PartOfDomain;admin=$admin;secureBoot=(Confirm-SecureBootUEFI);
    tpmPresent=$tpm.TpmPresent;tpmReady=$tpm.TpmReady;machineSidSha256=$sidHash;productRegistryCount=$products.Count;
    productServicesCount=$services.Count;productFiles=(Test-Path -LiteralPath 'C:\Program Files\Kermaria VPN' -ErrorAction Stop);
    productData=(Test-Path -LiteralPath 'C:\ProgramData\KermariaVPN' -ErrorAction Stop)}
