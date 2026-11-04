$ErrorActionPreference='Stop'
$credential=Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPC2Disposable.cred.xml')
$result=Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $credential -ScriptBlock {
 param($credential)
 $ErrorActionPreference='Stop'
 $id=[guid]'69cc8775-23ae-4651-90e7-1804cf8ad68b'
 $vm=Get-VM -Id $id; $nic=@(Get-VMNetworkAdapter -VM $vm)
 $snapshot=@(Get-VMSnapshot -VM $vm | Where-Object Id -eq ([guid]'c64ff38c-d29f-41be-8496-582400930922'))
 $switch=Get-VMSwitch -Id ([guid]'f0e42b40-096d-4807-aa63-e3dc077f5a96')
 if($vm.Name -ne 'KVP-P10D-C2-DISPOSABLE-20261104' -or $vm.State -ne 'Running' -or $snapshot.Count -ne 1 -or $nic.Count -ne 1 -or $nic[0].MacAddress -ne '00155D00D44E' -or $nic[0].SwitchId -ne $switch.Id -or $switch.SwitchType -ne 'Private'){throw 'C2 verification guard failed'}
 $guest=Invoke-Command -VMId $id -Credential $credential -ScriptBlock {
  $ErrorActionPreference='Stop'
  Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class CodeIntegrityQuery {
  [StructLayout(LayoutKind.Sequential)] public struct Info { public uint Length; public uint Options; }
  [DllImport("ntdll.dll")] public static extern int NtQuerySystemInformation(int infoClass, ref Info info, int length, out int returned);
  public static uint[] Read() { Info i = new Info(); i.Length = (uint)Marshal.SizeOf(typeof(Info)); int returned; int status = NtQuerySystemInformation(103, ref i, (int)i.Length, out returned); return new uint[] { unchecked((uint)status), i.Options, (uint)returned }; }
}
'@
  $ci=[CodeIntegrityQuery]::Read()
  $bcd=(& bcdedit.exe /enum '{current}' 2>&1 | Out-String);$code=$LASTEXITCODE
  $os=Get-CimInstance Win32_OperatingSystem
  $a=@(Get-NetAdapter | Where-Object {($_.MacAddress -replace '[:-]','') -eq '00155D00D44E'})
  if($a.Count -ne 1){throw 'Guest NIC mismatch'}
  $w='C:\LAB_ONLY\KVP-P10D-C2-ROLLBACK-20261104'
  [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');Computer=$env:COMPUTERNAME;Boot=$os.LastBootUpTime;SecureBoot=Confirm-SecureBootUEFI;Bcd=$bcd;BcdCode=$code;CiQueryStatus=$ci[0];CiOptions=$ci[1];CiReturnLength=$ci[2];CiTestSignEnabled=(($ci[1] -band 2) -ne 0);BitLocker=(Get-BitLockerVolume -MountPoint C:).ProtectionStatus.ToString();MAC=$a[0].MacAddress;IPv4=@(Get-NetIPAddress -InterfaceIndex $a[0].ifIndex -AddressFamily IPv4 | Select-Object IPAddress,PrefixLength);Routes=@(Get-NetRoute -AddressFamily IPv4 | Select-Object DestinationPrefix,NextHop,InterfaceIndex);DNS=@((Get-DnsClientServerAddress -InterfaceIndex $a[0].ifIndex -AddressFamily IPv4).ServerAddresses);Witness=(Get-FileHash -LiteralPath (Join-Path $w 'witness-one.txt') -Algorithm SHA256).Hash;WitnessTwo=Test-Path -LiteralPath (Join-Path $w 'witness-two.txt');Services=@(Get-Service -Name RpcSs,EventLog,Winmgmt | Select-Object Name,@{N='State';E={$_.Status.ToString()}});KermariaPnP=@(Get-PnpDevice | Where-Object {$_.FriendlyName -like '*Kermaria*' -or $_.InstanceId -like 'ROOT\KERMARIAVPNLAB*'} | Select-Object Status,FriendlyName,InstanceId)}
 }
 [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');VMId=$id;VMState=$vm.State.ToString();Checkpoint=$snapshot[0].Id;SecureBoot=(Get-VMFirmware -VM $vm).SecureBoot.ToString();NIC=$nic[0] | Select-Object Name,MacAddress,SwitchId;SwitchType=$switch.SwitchType.ToString();Guest=$guest}
}
$result | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath (Join-Path $PSScriptRoot 'verified-testmode.json') -Encoding UTF8
if($result.SecureBoot -ne 'Off' -or $result.Guest.SecureBoot -or $result.Guest.BcdCode -ne 0 -or $result.Guest.Bcd -notmatch '(?im)^\s*testsigning\s+(yes|oui)\s*$' -or $result.Guest.CiQueryStatus -ne 0 -or -not $result.Guest.CiTestSignEnabled -or $result.Guest.BitLocker -ne 'Off' -or $result.Guest.Witness -ne '63068F91582DC72F614D29273907FC8A26AB58AF33C3DA55D983CDAA47F6AE1D' -or $result.Guest.WitnessTwo -or @($result.Guest.IPv4 | Where-Object {$_.IPAddress -eq '198.18.20.3' -and $_.PrefixLength -eq 24}).Count -ne 1 -or @($result.Guest.Routes | Where-Object {$_.DestinationPrefix -eq '0.0.0.0/0'}).Count -ne 0 -or @($result.Guest.DNS).Count -ne 0 -or @($result.Guest.KermariaPnP).Count -ne 0 -or @($result.Guest.Services | Where-Object {$_.State -ne 'Running'}).Count -ne 0){throw 'C2 test mode verification failed'}
'C2_TESTMODE_NATIVE_PASS'
