$ErrorActionPreference = 'Stop'
$credential = Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPC2Disposable.cred.xml')
$result = Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $credential -ScriptBlock {
 param($credential)
 $ErrorActionPreference = 'Stop'
 $id=[guid]'69cc8775-23ae-4651-90e7-1804cf8ad68b'
 $sid=[guid]'c64ff38c-d29f-41be-8496-582400930922'
 $vm=Get-VM -Id $id
 $snapshot=@(Get-VMSnapshot -VM $vm | Where-Object Id -eq $sid)
 $nic=@(Get-VMNetworkAdapter -VM $vm)
 $disks=@(Get-VMHardDiskDrive -VM $vm)
 $sw=Get-VMSwitch -Id ([guid]'f0e42b40-096d-4807-aa63-e3dc077f5a96')
 if($vm.Name -ne 'KVP-P10D-C2-DISPOSABLE-20261104' -or $vm.Generation -ne 2 -or $vm.State -ne 'Running' -or $snapshot.Count -ne 1 -or $snapshot[0].VMId -ne $id -or $nic.Count -ne 1 -or $nic[0].Name -ne 'KVP-C2-Transport' -or $nic[0].MacAddress -ne '00155D00D44E' -or $nic[0].SwitchId -ne $sw.Id -or $sw.SwitchType -ne 'Private' -or $disks.Count -ne 1) {throw 'Identity, state, checkpoint, NIC or switch guard failed'}
 $path=$disks[0].Path
 $chain=@()
 while($path){
   $vhd=Get-VHD -Path $path
   if(-not $vhd.Path.StartsWith('F:\KVP-P10D-C2-DISPOSABLE-20261104\',[StringComparison]::OrdinalIgnoreCase)){throw 'Disk outside C2 directory'}
   $chain+= [pscustomobject]@{Path=$vhd.Path;ParentPath=$vhd.ParentPath;VhdType=$vhd.VhdType.ToString()}
   $path=$vhd.ParentPath
   if($chain.Count -gt 16){throw 'Disk chain too long'}
 }
 if($chain[-1].Path -ne 'F:\KVP-P10D-C2-DISPOSABLE-20261104\C2-final-system.vhdx'){throw 'Unexpected disk base'}
 $guest=Invoke-Command -VMId $id -Credential $credential -ScriptBlock {
   $ErrorActionPreference='Stop'
   $os=Get-CimInstance Win32_OperatingSystem
   $bcd=(& bcdedit.exe /enum '{current}' 2>&1 | Out-String); $code=$LASTEXITCODE
   $a=@(Get-NetAdapter | Where-Object {($_.MacAddress -replace '[:-]','') -eq '00155D00D44E'})
   if($a.Count -ne 1){throw 'Guest transport adapter mismatch'}
   $ips=@(Get-NetIPAddress -InterfaceIndex $a[0].ifIndex -AddressFamily IPv4 | Select-Object IPAddress,PrefixLength)
   $routes=@(Get-NetRoute -AddressFamily IPv4 | Select-Object DestinationPrefix,NextHop,InterfaceIndex)
   $dns=@((Get-DnsClientServerAddress -InterfaceIndex $a[0].ifIndex -AddressFamily IPv4).ServerAddresses)
   $w='C:\LAB_ONLY\KVP-P10D-C2-ROLLBACK-20261104'
   $bit=Get-BitLockerVolume -MountPoint C:
   [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');Computer=$env:COMPUTERNAME;OS=$os.Caption;Version=$os.Version;Boot=$os.LastBootUpTime;SecureBoot=Confirm-SecureBootUEFI;Bcd=$bcd;BcdCode=$code;BitLocker=$bit.ProtectionStatus.ToString();MAC=$a[0].MacAddress;IPs=$ips;Routes=$routes;DNS=$dns;Witness=(Get-FileHash -LiteralPath (Join-Path $w 'witness-one.txt') -Algorithm SHA256).Hash;WitnessTwo=Test-Path -LiteralPath (Join-Path $w 'witness-two.txt');KermariaPnP=@(Get-PnpDevice | Where-Object {$_.FriendlyName -like '*Kermaria*' -or $_.InstanceId -like 'ROOT\KERMARIAVPNLAB*'} | Select-Object Status,FriendlyName,InstanceId)}
 }
 [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');VMId=$vm.Id;Name=$vm.Name;State=$vm.State.ToString();SnapshotId=$snapshot[0].Id;SnapshotName=$snapshot[0].Name;SecureBoot=(Get-VMFirmware -VM $vm).SecureBoot.ToString();Tpm=(Get-VMSecurity -VM $vm).TpmEnabled;SwitchId=$sw.Id;SwitchType=$sw.SwitchType.ToString();NIC=$nic[0] | Select-Object Name,MacAddress,SwitchName,SwitchId;DiskChain=$chain;Guest=$guest}
}
$result | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath (Join-Path $PSScriptRoot 'preflight.json') -Encoding UTF8
if($result.Guest.BcdCode -ne 0 -or $result.SecureBoot -ne 'On' -or -not $result.Guest.SecureBoot -or $result.Guest.BitLocker -ne 'Off' -or $result.Guest.Witness -ne '63068F91582DC72F614D29273907FC8A26AB58AF33C3DA55D983CDAA47F6AE1D' -or $result.Guest.WitnessTwo -or @($result.Guest.IPs | Where-Object {$_.IPAddress -eq '198.18.20.3' -and $_.PrefixLength -eq 24}).Count -ne 1 -or @($result.Guest.Routes | Where-Object {$_.DestinationPrefix -eq '0.0.0.0/0'}).Count -ne 0 -or @($result.Guest.DNS).Count -ne 0 -or @($result.Guest.KermariaPnP).Count -ne 0){throw 'Guest baseline guard failed'}
'C2_PREFLIGHT_PASS'
