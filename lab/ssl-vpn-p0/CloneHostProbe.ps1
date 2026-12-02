param([Parameter(Mandatory)]$Request,[Parameter(Mandatory)][pscredential]$Credential,[Parameter(Mandatory)][string]$GuestProbe)
$ErrorActionPreference='Stop'
if($env:COMPUTERNAME -cne 'KERMARIA-SRV-01'){throw 'Hôte Hyper-V différent.'}
$id=[guid]'371a79f4-724c-47d5-ba99-501df8ea3db9';$vm=Get-VM -Id $id -ErrorAction Stop
if($vm.Name -cne 'KVP-SSL-P0-CLIENT-CLONE' -or $vm.State -ne 'Running'){throw 'Clone Hyper-V différent.'}
$nics=@(Get-VMNetworkAdapter -VM $vm);if($nics.Count -ne 1 -or $nics[0].SwitchId -ne [guid]'36845542-86df-429a-bedf-792474872bfa'){throw 'Réseau clone non conforme.'}
$switch=Get-VMSwitch -Id $nics[0].SwitchId
$allowed=@('371a79f4-724c-47d5-ba99-501df8ea3db9','6ea7a841-899e-4635-be76-39f0795ee371','fde67366-90b7-412e-a5ed-c056b5071df2','af6eee36-b2de-4ea6-a02c-b0b7497f7280')
$foreign=@(Get-VMNetworkAdapter -All|Where-Object {$_.SwitchId -eq $switch.Id -and $_.VMId.ToString() -notin $allowed})
$drives=@(Get-VMHardDiskDrive -VM $vm);if($drives.Count -ne 1){throw 'Disques clone ambigus.'}
$chain=@();$p=$drives[0].Path
while($p){$v=Get-VHD -Path $p -ErrorAction Stop;$file=Get-Item -LiteralPath $v.Path -Force
    if(($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or -not $v.Path.StartsWith('F:\KermariaVPN\VM\SSL-P0\ClientClone\import\',[StringComparison]::OrdinalIgnoreCase)){throw 'Chaîne disque étrangère ou redirigée.'}
    $chain+= $v.Path;if($chain.Count -gt 12){throw 'Chaîne disque ambiguë.'};$p=$v.ParentPath}
$fw=Get-VMFirmware -VM $vm;$security=Get-VMSecurity -VM $vm
$session=New-PSSession -VMId $id -Credential $Credential -ErrorAction Stop
try{$guest=Invoke-Command -Session $session -ArgumentList $Request -ScriptBlock ([scriptblock]::Create($GuestProbe)) -ErrorAction Stop}
finally{Remove-PSSession -Session $session}
if($null -eq $guest){throw 'Observation invité absente.'}
[pscustomobject]@{vmId=$vm.Id.ToString();vmName=$vm.Name;vmState=$vm.State.ToString();nicCount=$nics.Count;switchName=$switch.Name;
    switchId=$switch.Id.ToString();switchType=$switch.SwitchType.ToString();foreignSwitchMembers=$foreign.Count;independentDisk=$true;
    hostSecureBoot=($fw.SecureBoot.ToString() -ceq 'On');hostTpm=$security.TpmEnabled;computer=$guest.computer;domain=$guest.domain;
    admin=$guest.admin;secureBoot=$guest.secureBoot;tpmPresent=$guest.tpmPresent;tpmReady=$guest.tpmReady;machineSidSha256=$guest.machineSidSha256;
    productRegistryCount=$guest.productRegistryCount;productServicesCount=$guest.productServicesCount;productFiles=$guest.productFiles;productData=$guest.productData}
