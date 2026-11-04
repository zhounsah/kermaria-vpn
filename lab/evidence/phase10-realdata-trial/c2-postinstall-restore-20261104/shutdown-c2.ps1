$ErrorActionPreference='Stop'
$result=Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ScriptBlock {
 $ErrorActionPreference='Stop'
 $id=[guid]'69cc8775-23ae-4651-90e7-1804cf8ad68b'
 $sid=[guid]'c64ff38c-d29f-41be-8496-582400930922'
 $vm=Get-VM -Id $id
 $nic=@(Get-VMNetworkAdapter -VM $vm)
 $snap=@(Get-VMSnapshot -VM $vm | Where-Object Id -eq $sid)
 if($vm.Name -ne 'KVP-P10D-C2-DISPOSABLE-20261104' -or $vm.State -ne 'Running' -or $snap.Count -ne 1 -or $nic.Count -ne 1 -or $nic[0].MacAddress -ne '00155D00D44E' -or $nic[0].SwitchId -ne [guid]'f0e42b40-096d-4807-aa63-e3dc077f5a96'){throw 'C2 identity guard failed'}
 Stop-VM -VM $vm -ErrorAction Stop
 $vm=Get-VM -Id $id
 [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');VMId=$id;Action='Stop-VM (shutdown guest)';State=$vm.State.ToString()}
}
$result | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $PSScriptRoot 'shutdown.json') -Encoding UTF8
if($result.State -ne 'Off'){throw 'C2 did not stop cleanly'}
'C2_SHUTDOWN_PASS'
