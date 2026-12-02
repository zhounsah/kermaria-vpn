[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
if($env:COMPUTERNAME -cne 'KERMARIA-SRV-01'){throw 'WRONG_HYPERV_HOST'}
$vm=Get-VM -Id '85e509cf-fc64-42de-92bd-f7aa3da20516'
if($vm.Name -cne 'KVP-IPSEC-S2S-WINDOWS' -or $vm.State -ne 'Running'){throw 'VM_SCOPE_MISMATCH'}
$a=@(Get-VMNetworkAdapter -VM $vm)
if($a.Count -ne 2 -or @($a|Where-Object {$_.SwitchName -notin @('KVP-IPSEC-S2S-WAN','KVP-IPSEC-S2S-LAN-A') -or (Get-VMSwitch -Id $_.SwitchId).SwitchType -ne 'Private'}).Count){throw 'NETWORK_SCOPE_MISMATCH'}
$vault=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KermariaQualification-IPsec-S2S'
$guest=Import-Clixml -LiteralPath (Join-Path $vault 'Server.cred.xml')
$result=Invoke-Command -VMId $vm.Id -Credential $guest -ScriptBlock {
    $ErrorActionPreference='Stop'
    if($env:COMPUTERNAME -cne 'KVP-S2S-WIN' -or (Get-CimInstance Win32_ComputerSystem).PartOfDomain -or @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count){throw 'GUEST_SCOPE_MISMATCH'}
    $services=@(Get-CimInstance Win32_Service | Where-Object {$_.Name -in @('KermariaVpnServerEngine','KermariaVpnServerManagement','IKEEXT')} | Select-Object Name,State,StartMode,ExitCode,ServiceSpecificExitCode)
    $guard=Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard
    $events=@(Get-WinEvent -FilterHashtable @{LogName='System';ProviderName='Service Control Manager';StartTime=(Get-Date).AddMinutes(-20)} -ErrorAction SilentlyContinue | Where-Object {$_.Message -match 'KermariaVpnServerEngine|KermariaVpnServerManagement'} | Select-Object -First 12 TimeCreated,Id,LevelDisplayName,Message)
    [pscustomobject]@{computer=$env:COMPUTERNAME;secureBoot=Confirm-SecureBootUEFI;hvciRunning=@($guard.SecurityServicesRunning);services=$services;events=$events;utc=[datetime]::UtcNow.ToString('o')}
}
$path='F:\KermariaVPN\VM\IPSEC-S2S-20261202\windows-after-hvci-diagnostic-1.0.57.json'
if(Test-Path -LiteralPath $path){throw 'RECEIPT_EXISTS'}
$result|ConvertTo-Json -Depth 5|Set-Content -LiteralPath $path -Encoding UTF8
