$ErrorActionPreference = 'Stop'
$vmName = 'KVP-P10-WPF-NATIVE-20261105'
$base = 'F:\KVP-P10-WPF-NATIVE-20261105'
$iso = 'C:\ISO\fr-fr_windows_11_business_editions_version_25h2_updated_july_2026_x64_dvd_71bc1fef.iso'
$isoHash = '2F11A0D7698209DB2D3D78C66DF53FE571433B5E7604E02578F103E772A378D3'
$guestBytes = New-Object byte[] 24
[System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($guestBytes)
$password = 'KvP!' + ([Convert]::ToHexString($guestBytes)) + 'a9'
$guestCred = [pscredential]::new('KvpNativeAdmin', (ConvertTo-SecureString $password -AsPlainText -Force))
$credentialPath = (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPNativeWpf20261105.cred.xml')
if (Test-Path -LiteralPath $credentialPath) { throw 'Credential path already exists' }
$guestCred | Export-Clixml -LiteralPath $credentialPath
$result = Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $vmName,$base,$iso,$isoHash,$guestCred -ScriptBlock {
 param($name,$base,$iso,$expectedHash,$cred)
 $ErrorActionPreference='Stop'
 $v = Get-Volume -DriveLetter F
 if ($v.HealthStatus -ne 'Healthy' -or $v.FileSystem -ne 'NTFS' -or $v.SizeRemaining -lt 400GB) { throw 'F capacity/health guard failed' }
 if (Get-VM -Name $name -ErrorAction SilentlyContinue) { throw 'VM already exists' }
 if (Test-Path -LiteralPath $base) { throw 'Target directory already exists' }
 if ((Get-FileHash -LiteralPath $iso -Algorithm SHA256).Hash -ne $expectedHash) { throw 'ISO hash changed' }
 $isoDisk=Get-DiskImage -ImagePath $iso
 if (-not $isoDisk.Attached) { throw 'Pre-existing ISO mount disappeared' }
 $isoVolume=$isoDisk | Get-Volume
 $wim=($isoVolume.DriveLetter + ':\sources\install.wim')
 $image=Get-WindowsImage -ImagePath $wim -Index 5
 if ($image.EditionId -ne 'Professional' -or $image.Version -ne '10.0.26200.8875') { throw 'Image mismatch' }
 $free = @('W','X','Y','Z') | Where-Object { -not (Get-Volume -DriveLetter $_ -ErrorAction SilentlyContinue) -and -not (Get-PSDrive -Name $_ -ErrorAction SilentlyContinue) }
 if ($free.Count -lt 2) { throw 'No unassigned letters for isolated VHD' }
 $efiLetter=$free[0];$osLetter=$free[1]
 New-Item -ItemType Directory -Path $base | Out-Null
 $acl=Get-Acl $base
 $acl.SetAccessRuleProtection($true,$false)
 foreach($sid in @('S-1-5-18','S-1-5-32-544')) {
  $rule=[System.Security.AccessControl.FileSystemAccessRule]::new([System.Security.Principal.SecurityIdentifier]::new($sid),'FullControl','ContainerInherit,ObjectInherit','None','Allow')
  $acl.AddAccessRule($rule)
 }
 Set-Acl -LiteralPath $base -AclObject $acl
 $diskPath=Join-Path $base 'Native-system.vhdx'
 New-VHD -Path $diskPath -Dynamic -SizeBytes 64GB | Out-Null
 $mounted=Mount-VHD -Path $diskPath -Passthru
 try {
  $disk=$mounted | Get-Disk
  if ($disk.Number -eq 0 -or $disk.PartitionStyle -ne 'RAW' -or $disk.Size -ne 64GB -or $disk.BusType -ne 'File Backed Virtual') { throw ('Unexpected mounted disk ' + ($disk | Out-String)) }
  Initialize-Disk -Number $disk.Number -PartitionStyle GPT
  New-Partition -DiskNumber $disk.Number -Size 260MB -GptType '{C12A7328-F81F-11D2-BA4B-00A0C93EC93B}' -DriveLetter $efiLetter | Out-Null
  Format-Volume -DriveLetter $efiLetter -FileSystem FAT32 -NewFileSystemLabel 'KVP_NATIVE_EFI' -Confirm:$false | Out-Null
  New-Partition -DiskNumber $disk.Number -Size 16MB -GptType '{E3C9E316-0B5C-4DB8-817D-F92DF00215AE}' | Out-Null
  New-Partition -DiskNumber $disk.Number -UseMaximumSize -DriveLetter $osLetter | Out-Null
  Format-Volume -DriveLetter $osLetter -FileSystem NTFS -NewFileSystemLabel 'KVP_NATIVE_OS' -Confirm:$false | Out-Null
  $osRoot = $osLetter + ':\'
  & dism.exe /English /Apply-Image ("/ImageFile:$wim") /Index:5 ("/ApplyDir:$osRoot") /CheckIntegrity | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "DISM apply failed: $LASTEXITCODE" }
  $plain=$cred.GetNetworkCredential().Password
  $answer=@"
<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend">
 <settings pass="specialize"><component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS"><ComputerName>KVP-P10-WPF-05</ComputerName><TimeZone>Romance Standard Time</TimeZone></component></settings>
 <settings pass="oobeSystem"><component name="Microsoft-Windows-International-Core" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS"><InputLocale>fr-FR</InputLocale><SystemLocale>fr-FR</SystemLocale><UILanguage>fr-FR</UILanguage><UserLocale>fr-FR</UserLocale></component><component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS"><OOBE><HideEULAPage>true</HideEULAPage><HideOnlineAccountScreens>true</HideOnlineAccountScreens><HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE></OOBE><UserAccounts><LocalAccounts><LocalAccount wcm:action="add" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State"><Name>KvpNativeAdmin</Name><Group>Administrators</Group><Password><Value>$plain</Value><PlainText>true</PlainText></Password></LocalAccount></LocalAccounts></UserAccounts></component></settings>
</unattend>
"@
  $panther=Join-Path $osRoot 'Windows\Panther'
  New-Item -ItemType Directory -Path $panther -Force | Out-Null
  [System.IO.File]::WriteAllText((Join-Path $panther 'unattend.xml'),$answer,[System.Text.UTF8Encoding]::new($false))
  & bcdboot.exe (Join-Path $osRoot 'Windows') /s ($efiLetter + ':') /f UEFI | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "BCDBOOT failed: $LASTEXITCODE" }
 } finally { Dismount-VHD -Path $diskPath }
 $hash=(Get-FileHash -LiteralPath $diskPath -Algorithm SHA256).Hash
 $vm=New-VM -Name $name -Generation 2 -MemoryStartupBytes 2GB -Path $base -NoVHD
 Set-VM -VM $vm -ProcessorCount 4 -CheckpointType Standard -AutomaticCheckpointsEnabled $false
 Set-VMMemory -VM $vm -DynamicMemoryEnabled $true -StartupBytes 2GB -MinimumBytes 2GB -MaximumBytes 4GB
 Get-VMNetworkAdapter -VM $vm | Remove-VMNetworkAdapter
 Add-VMHardDiskDrive -VM $vm -Path $diskPath
 Set-VMKeyProtector -VM $vm -NewLocalKeyProtector
 Enable-VMTPM -VM $vm
 $vm=Get-VM -Id $vm.Id
 $nics=@(Get-VMNetworkAdapter -VM $vm)
 if($nics.Count -ne 0 -or $vm.Generation -ne 2 -or $vm.State -ne 'Off') { throw 'VM isolation guard failed' }
 $fw=Get-VMFirmware -VM $vm
 if($fw.SecureBoot -ne 'On') { throw 'Secure Boot is not On' }
 [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');Name=$name;Id=$vm.Id;Disk=$diskPath;DiskSha256BeforeFirstBoot=$hash;NICs=$nics.Count;SecureBoot=$fw.SecureBoot.ToString();TPM=(Get-VMSecurity -VM $vm).TpmEnabled;Memory=$vm.MemoryStartup;ISO=$iso;ImageVersion=$image.Version.ToString()}
}
$result | ConvertTo-Json -Depth 6 | Set-Content -Encoding utf8 -LiteralPath 'lab/evidence/native-wpf-web-20261105/vm-created.json'
$result | ConvertTo-Json -Depth 6 -Compress
