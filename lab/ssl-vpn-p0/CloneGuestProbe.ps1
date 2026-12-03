param([Parameter(Mandatory)]$Request)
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
$services=@(Get-CimInstance Win32_Service -Filter "Name LIKE 'KermariaVpn%'" -ErrorAction Stop)
[pscustomobject]@{computer=$env:COMPUTERNAME;domain=$system.PartOfDomain;admin=$admin;secureBoot=(Confirm-SecureBootUEFI);
    tpmPresent=$tpm.TpmPresent;tpmReady=$tpm.TpmReady;machineSidSha256=$sidHash;productRegistryCount=$products.Count;
    productServicesCount=$services.Count;productFiles=(Test-Path -LiteralPath 'C:\Program Files\Kermaria VPN' -ErrorAction Stop);
    productData=(Test-Path -LiteralPath 'C:\ProgramData\KermariaVPN' -ErrorAction Stop)}
