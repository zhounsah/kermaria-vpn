$ErrorActionPreference='Stop'
$result=Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ScriptBlock {
 $ErrorActionPreference='Stop'
 $id=[guid]'69cc8775-23ae-4651-90e7-1804cf8ad68b'
 $vm=Get-VM -Id $id
 $snap=@(Get-VMSnapshot -VM $vm | Where-Object Id -eq ([guid]'c64ff38c-d29f-41be-8496-582400930922'))
 $nic=@(Get-VMNetworkAdapter -VM $vm)
 if($vm.Name -ne 'KVP-P10D-C2-DISPOSABLE-20261104' -or $vm.State -ne 'Off' -or $snap.Count -ne 1 -or $nic.Count -ne 1 -or $nic[0].MacAddress -ne '00155D00D44E' -or $nic[0].SwitchId -ne [guid]'f0e42b40-096d-4807-aa63-e3dc077f5a96' -or (Get-VMFirmware -VM $vm).SecureBoot -ne 'On'){throw 'C2 firmware guard failed'}
 Set-VMFirmware -VM $vm -EnableSecureBoot Off -ErrorAction Stop
 [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');VMId=$id;Action='Set-VMFirmware -EnableSecureBoot Off';State=(Get-VM -Id $id).State.ToString();SecureBoot=(Get-VMFirmware -VM (Get-VM -Id $id)).SecureBoot.ToString()}
}
$result | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $PSScriptRoot 'firmware.json') -Encoding UTF8
if($result.State -ne 'Off' -or $result.SecureBoot -ne 'Off'){throw 'Firmware result mismatch'}
'C2_FIRMWARE_OFF_PASS'
