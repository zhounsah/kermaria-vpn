$ErrorActionPreference='Stop'
$pre=Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'preflight.json') | ConvertFrom-Json
if($pre.VMId -ne '69cc8775-23ae-4651-90e7-1804cf8ad68b' -or $pre.SecureBoot -ne 'On' -or -not $pre.Guest.SecureBoot -or $pre.Guest.Bcd -match '(?im)^\s*testsigning\s+' -or $pre.Guest.Bcd -match '(?im)^\s*nointegritychecks\s+'){throw 'Restored BCD or firmware mismatch'}
$credential=Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPC2Disposable.cred.xml')
$result=Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $credential -ScriptBlock {
 param($credential)
 $id=[guid]'69cc8775-23ae-4651-90e7-1804cf8ad68b';$vm=Get-VM -Id $id
 if($vm.Name -ne 'KVP-P10D-C2-DISPOSABLE-20261104' -or $vm.State -ne 'Running' -or (Get-VMFirmware -VM $vm).SecureBoot -ne 'On'){throw 'C2 restore guest guard failed'}
 Invoke-Command -VMId $id -Credential $credential -ScriptBlock {
  $w='C:\LAB_ONLY\KVP-P10D-C2-ROLLBACK-20261104'
  [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');Computer=$env:COMPUTERNAME;Services=@(Get-Service -Name RpcSs,EventLog,Winmgmt | Select-Object Name,@{N='State';E={$_.Status.ToString()}});Tpm=Get-Tpm | Select-Object TpmPresent,TpmReady;Witness=(Get-FileHash -LiteralPath (Join-Path $w 'witness-one.txt') -Algorithm SHA256).Hash;WitnessTwo=Test-Path -LiteralPath (Join-Path $w 'witness-two.txt');Staged25H2=Test-Path -LiteralPath 'C:\LAB_ONLY\DATA_TRIAL-25H2-stage-20261104';SecureBoot=Confirm-SecureBootUEFI}
 }
}
$result | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $PSScriptRoot 'verified-restored.json') -Encoding UTF8
if($result.Computer -ne 'KVP-P10D-C2' -or -not $result.SecureBoot -or -not $result.Tpm.TpmReady -or $result.Witness -ne '63068F91582DC72F614D29273907FC8A26AB58AF33C3DA55D983CDAA47F6AE1D' -or $result.WitnessTwo -or @($result.Services | Where-Object State -ne 'Running').Count -ne 0){throw 'Restored guest mismatch'}
'C2_TESTMODE_ROLLBACK_PASS'
