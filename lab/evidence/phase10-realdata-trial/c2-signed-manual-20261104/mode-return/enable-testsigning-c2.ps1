$ErrorActionPreference='Stop'
$credential=Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPC2Disposable.cred.xml')
$result=Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $credential -ScriptBlock {
 param($credential)
 $ErrorActionPreference='Stop'
 $id=[guid]'69cc8775-23ae-4651-90e7-1804cf8ad68b'
 $vm=Get-VM -Id $id
 $nic=@(Get-VMNetworkAdapter -VM $vm)
 $snap=@(Get-VMSnapshot -VM $vm | Where-Object Id -eq ([guid]'c64ff38c-d29f-41be-8496-582400930922'))
 if($vm.Name -ne 'KVP-P10D-C2-DISPOSABLE-20261104' -or $vm.State -ne 'Running' -or $snap.Count -ne 1 -or $nic.Count -ne 1 -or $nic[0].MacAddress -ne '00155D00D44E' -or $nic[0].SwitchId -ne [guid]'f0e42b40-096d-4807-aa63-e3dc077f5a96' -or (Get-VMFirmware -VM $vm).SecureBoot -ne 'Off'){throw 'C2 BCD host guard failed'}
 Invoke-Command -VMId $id -Credential $credential -ScriptBlock {
  $ErrorActionPreference='Stop'
  if($env:COMPUTERNAME -ne 'KVP-P10D-C2' -or (Confirm-SecureBootUEFI) -or (Get-BitLockerVolume -MountPoint C:).ProtectionStatus -ne 'Off'){throw 'C2 BCD guest guard failed'}
  $output=(& bcdedit.exe /set '{current}' testsigning on 2>&1 | Out-String);$code=$LASTEXITCODE
  $current=(& bcdedit.exe /enum '{current}' 2>&1 | Out-String);$readCode=$LASTEXITCODE
  [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');Action='bcdedit /set {current} testsigning on';Code=$code;Output=$output;ReadCode=$readCode;Bcd=$current;SecureBoot=Confirm-SecureBootUEFI}
 }
}
$result | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $PSScriptRoot 'testsigning-set.json') -Encoding UTF8
if($result.Code -ne 0 -or $result.ReadCode -ne 0 -or $result.Bcd -notmatch '(?im)^\s*testsigning\s+(yes|oui)\s*$'){throw 'BCD testsigning set not confirmed'}
'C2_BCD_SET_PASS_REBOOT_REQUIRED'
