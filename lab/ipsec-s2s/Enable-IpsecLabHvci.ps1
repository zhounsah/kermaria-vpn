[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
if($env:COMPUTERNAME -cne 'KERMARIA-SRV-01'){throw 'WRONG_HYPERV_HOST'}
$root='F:\KermariaVPN\VM\IPSEC-S2S-20261202'
$path=Join-Path $root 'windows-hvci-configured-1.0.57.json'
if(Test-Path -LiteralPath $path){throw 'RECEIPT_EXISTS'}
$vm=Get-VM -Id '85e509cf-fc64-42de-92bd-f7aa3da20516'
if($vm.Name -cne 'KVP-IPSEC-S2S-WINDOWS' -or $vm.State -ne 'Running'){throw 'VM_SCOPE_MISMATCH'}
if(@(Get-ScheduledTask | Where-Object {$_.TaskName -like 'KVP-IPSEC-S2S-*' -and $_.State -eq 'Running' -and $_.TaskName -cne 'KVP-IPSEC-S2S-ENABLE-HVCI-157'}).Count){throw 'LAB_TASK_RUNNING'}
if(@(Get-VMSnapshot -VM $vm -Name 'IPSEC-S2S-157-PRE-HVCI'|Where-Object Id -eq '21264a62-9456-45a0-8b13-1f8ddd1f7601').Count -ne 1){throw 'CHECKPOINT_UNCONFIRMED'}
$adapters=@(Get-VMNetworkAdapter -VM $vm)
if($adapters.Count -ne 2 -or @($adapters|Where-Object {$_.SwitchName -notin @('KVP-IPSEC-S2S-WAN','KVP-IPSEC-S2S-LAN-A') -or (Get-VMSwitch -Id $_.SwitchId).SwitchType -ne 'Private'}).Count){throw 'NETWORK_SCOPE_MISMATCH'}
$vault=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KermariaQualification-IPsec-S2S'
$guest=Import-Clixml -LiteralPath (Join-Path $vault 'Server.cred.xml')
$result=Invoke-Command -VMId $vm.Id -Credential $guest -ScriptBlock {
    $ErrorActionPreference='Stop'
    if($env:COMPUTERNAME -cne 'KVP-S2S-WIN' -or (Get-CimInstance Win32_ComputerSystem).PartOfDomain -or -not (Confirm-SecureBootUEFI) -or @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count){throw 'GUEST_SCOPE_MISMATCH'}
    $base='HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard'
    $hvci=Join-Path $base 'Scenarios\HypervisorEnforcedCodeIntegrity'
    $oldBase=Get-ItemProperty -LiteralPath $base -ErrorAction SilentlyContinue
    $oldHvci=Get-ItemProperty -LiteralPath $hvci -ErrorAction SilentlyContinue
    $before=[pscustomobject]@{baseExists=Test-Path -LiteralPath $base;hvciExists=Test-Path -LiteralPath $hvci;enableVbs=$oldBase.EnableVirtualizationBasedSecurity;platformFeatures=$oldBase.RequirePlatformSecurityFeatures;hvciEnabled=$oldHvci.Enabled;hvciLocked=$oldHvci.Locked}
    if($oldHvci.Locked -eq 1){throw 'HVCI_LOCKED_CONFIGURATION_REQUIRES_REVIEW'}
    if($null -ne $oldBase.RequirePlatformSecurityFeatures -and $oldBase.RequirePlatformSecurityFeatures -notin @(0,1)){throw 'EXISTING_PLATFORM_SECURITY_REQUIRES_REVIEW'}
    $baseline='C:\KVP-IPSEC-S2S-LAB\hvci-before-20261202.json'
    if(Test-Path -LiteralPath $baseline){throw 'BASELINE_EXISTS'}
    $before|ConvertTo-Json -Depth 3|Set-Content -LiteralPath $baseline -Encoding UTF8
    if(-not (Test-Path -LiteralPath $base)){New-Item -Path $base|Out-Null}
    if(-not (Test-Path -LiteralPath $hvci)){New-Item -Path $hvci -Force|Out-Null}
    New-ItemProperty -LiteralPath $base -Name EnableVirtualizationBasedSecurity -PropertyType DWord -Value 1 -Force|Out-Null
    New-ItemProperty -LiteralPath $base -Name RequirePlatformSecurityFeatures -PropertyType DWord -Value 1 -Force|Out-Null
    New-ItemProperty -LiteralPath $hvci -Name Enabled -PropertyType DWord -Value 1 -Force|Out-Null
    [pscustomobject]@{computer=$env:COMPUTERNAME;previous=$before;secureBoot=$true;configurationWritten=$true;rebootRequired=$true;utc=[datetime]::UtcNow.ToString('o')}
}
$result|ConvertTo-Json -Depth 4|Set-Content -LiteralPath $path -Encoding UTF8
