[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
if($env:COMPUTERNAME -cne 'KERMARIA-SRV-01'){throw 'WRONG_HYPERV_HOST'}
$vm=Get-VM -Id '85e509cf-fc64-42de-92bd-f7aa3da20516'
if($vm.Name -cne 'KVP-IPSEC-S2S-WINDOWS' -or $vm.State -ne 'Running'){throw 'VM_SCOPE_MISMATCH'}
$adapters=@(Get-VMNetworkAdapter -VM $vm)
if($adapters.Count -ne 2 -or @($adapters|Where-Object {$_.SwitchName -notin @('KVP-IPSEC-S2S-WAN','KVP-IPSEC-S2S-LAN-A') -or (Get-VMSwitch -Id $_.SwitchId).SwitchType -ne 'Private'}).Count){throw 'NETWORK_SCOPE_MISMATCH'}
$vault=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KermariaQualification-IPsec-S2S'
$guest=Import-Clixml -LiteralPath (Join-Path $vault 'Server.cred.xml')
$result=Invoke-Command -VMId $vm.Id -Credential $guest -ScriptBlock {
    $ErrorActionPreference='Stop'
    if($env:COMPUTERNAME -cne 'KVP-S2S-WIN' -or (Get-CimInstance Win32_ComputerSystem).PartOfDomain -or @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count){throw 'GUEST_SCOPE_MISMATCH'}
    $guard=Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard
    [pscustomobject]@{computer=$env:COMPUTERNAME;secureBoot=Confirm-SecureBootUEFI;virtualizationBasedSecurityStatus=$guard.VirtualizationBasedSecurityStatus;securityServicesConfigured=@($guard.SecurityServicesConfigured);securityServicesRunning=@($guard.SecurityServicesRunning);availableSecurityProperties=@($guard.AvailableSecurityProperties);requiredSecurityProperties=@($guard.RequiredSecurityProperties);utc=[datetime]::UtcNow.ToString('o')}
}
$path='F:\KermariaVPN\VM\IPSEC-S2S-20261202\windows-hvci-after-restart-1.0.57.json'
if(Test-Path -LiteralPath $path){throw 'RECEIPT_EXISTS'}
$result|ConvertTo-Json -Depth 4|Set-Content -LiteralPath $path -Encoding UTF8
