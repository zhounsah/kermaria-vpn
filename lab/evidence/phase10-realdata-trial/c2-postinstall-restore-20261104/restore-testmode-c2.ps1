$ErrorActionPreference='Stop'
$result=Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ScriptBlock {
 $ErrorActionPreference='Stop'
 $id=[guid]'69cc8775-23ae-4651-90e7-1804cf8ad68b';$sid=[guid]'c64ff38c-d29f-41be-8496-582400930922'
 $vm=Get-VM -Id $id; $snap=@(Get-VMSnapshot -VM $vm | Where-Object Id -eq $sid); $nic=@(Get-VMNetworkAdapter -VM $vm);$disks=@(Get-VMHardDiskDrive -VM $vm)
 if($vm.Name -ne 'KVP-P10D-C2-DISPOSABLE-20261104' -or $vm.State -ne 'Off' -or $snap.Count -ne 1 -or $snap[0].VMId -ne $id -or $nic.Count -ne 1 -or $nic[0].MacAddress -ne '00155D00D44E' -or $nic[0].SwitchId -ne [guid]'f0e42b40-096d-4807-aa63-e3dc077f5a96' -or $disks.Count -ne 1 -or -not $disks[0].Path.StartsWith('F:\KVP-P10D-C2-DISPOSABLE-20261104\',[StringComparison]::OrdinalIgnoreCase)){throw 'C2 restore guard failed'}
 Restore-VMSnapshot -VMSnapshot $snap[0] -Confirm:$false -ErrorAction Stop
 $vm=Get-VM -Id $id
 [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');VMId=$id;CheckpointId=$sid;Action='Restore-VMSnapshot';State=$vm.State.ToString();SecureBoot=(Get-VMFirmware -VM $vm).SecureBoot.ToString()}
}
$result | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $PSScriptRoot 'restored-testmode.json') -Encoding UTF8
if($result.State -ne 'Off'){throw 'Unexpected VM state after restore'}
'C2_RESTORE_INVOKED'
