$ErrorActionPreference='Stop'
$result=Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ScriptBlock {
 $ErrorActionPreference='Stop'
 $id=[guid]'69cc8775-23ae-4651-90e7-1804cf8ad68b';$vm=Get-VM -Id $id
 $snap=@(Get-VMSnapshot -VM $vm | Where-Object Id -eq ([guid]'c64ff38c-d29f-41be-8496-582400930922'));$nic=@(Get-VMNetworkAdapter -VM $vm)
 if($vm.Name -ne 'KVP-P10D-C2-DISPOSABLE-20261104' -or $vm.State -ne 'Off' -or $snap.Count -ne 1 -or $nic.Count -ne 1 -or $nic[0].MacAddress -ne '00155D00D44E' -or $nic[0].SwitchId -ne [guid]'f0e42b40-096d-4807-aa63-e3dc077f5a96' -or (Get-VMFirmware -VM $vm).SecureBoot -ne 'On'){throw 'Restored VM start guard failed'}
 Start-VM -VM $vm -ErrorAction Stop
 [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');VMId=$id;Action='Start restored C2';State=(Get-VM -Id $id).State.ToString();SecureBoot=(Get-VMFirmware -VM (Get-VM -Id $id)).SecureBoot.ToString()}
}
$result | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $PSScriptRoot 'start-restored.json') -Encoding UTF8
if($result.State -ne 'Running' -or $result.SecureBoot -ne 'On'){throw 'Restored VM start verification failed'}
'C2_RESTORED_START_PASS'
