#requires -Version 7.2
[CmdletBinding()]
param([Parameter(Mandatory)][string]$OutputPath)
$ErrorActionPreference='Stop'
# Read-only collector for the explicitly identified pair. NO start/stop/restore,
# switch/NIC modification, guest command, key/journal or signer access.
if($env:COMPUTERNAME -ine 'KERMARIA-SRV-01'){throw 'Exact authorized Hyper-V host required'}
$switchId=[guid]'610823e6-33aa-49dd-9772-bb9251439b64'
$ids=@([guid]'0634154f-b832-42cd-8d81-d556349e5a4f',[guid]'d65dce9c-1f70-4285-b57d-f2cbeb847b72')
$expected=@('KVP-MANAGED-CTRL-LAB','KVP-SPEED8-CLIENT-20261110')
$switch=Get-VMSwitch -Id $switchId -ErrorAction Stop
if($switch.Name -cne 'KVP-SPEED8' -or [string]$switch.SwitchType -cne 'Private'){throw 'Private bench switch mismatch'}
$neighbours=@(Get-VMNetworkAdapter -All -ErrorAction Stop|Where-Object {$_.SwitchId -eq $switchId})
if($neighbours.Count -ne 2 -or @($neighbours|Where-Object {$_.VMId -notin $ids}).Count){throw 'Unexpected member of isolated switch'}
$vms=@(foreach($index in 0..1){
 $vm=Get-VM -Id $ids[$index] -ErrorAction Stop
 if($vm.Name -cne $expected[$index]){throw 'Exact VM identity mismatch'}
 $adapters=@(Get-VMNetworkAdapter -VM $vm -ErrorAction Stop)
 if($adapters.Count -ne 1 -or $adapters[0].SwitchId -ne $switchId){throw 'VM has another network path'}
 $checkpoint=@(Get-VMSnapshot -VM $vm -ErrorAction Stop|Where-Object {$_.Name -ceq 'KVP-S11S12-PRE-20261113-2245'})
 if($checkpoint.Count -ne 1){throw 'Unique rollback checkpoint not confirmed'}
 [ordered]@{id=$vm.Id.ToString();name=$vm.Name;state=[string]$vm.State;mac=[string]$adapters[0].MacAddress;adapterSwitchIds=@($adapters[0].SwitchId.ToString());checkpointName=$checkpoint[0].Name;checkpointId=$checkpoint[0].Id.ToString()}
})
$record=[ordered]@{schema='kermaria-hyperv-private-bench-observation-v1';host='KERMARIA-SRV-01.home.bzh';capturedAtUtc=[DateTime]::UtcNow.ToString('o');readOnly=$true;productionGo=$false;switchName=$switch.Name;switchId=$switch.Id.ToString();switchType=[string]$switch.SwitchType;virtualMachines=$vms;guestIdentityLiveVerified=$false;ownerExecutionApprovalIssued=$false}
$bytes=[Text.Encoding]::UTF8.GetBytes(($record|ConvertTo-Json -Depth 6)+"`n")
$stream=[IO.File]::Open($OutputPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
try{$stream.Write($bytes,0,$bytes.Length);$stream.Flush($true)}finally{$stream.Dispose()}
'Read-only host snapshot written; guest identities, rollback test and campaign authorization are NOT implied.'
