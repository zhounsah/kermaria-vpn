param(
    [Parameter(Mandatory)][ValidateSet('Server','Client','Peer')][string]$Role,
    [Parameter(Mandatory)][string]$PrivateDirectory,
    [Parameter(Mandatory)][string]$EvidenceDirectory
)
$ErrorActionPreference='Stop'
$suffix=if($Role -eq 'Server'){'SERVER'}elseif($Role -eq 'Client'){'CLIENT'}else{'PEER'}
$name="KVP-V213-$suffix-CLEAN-20261108"
$computer=if($Role -eq 'Server'){'KVP-V213-SRV'}elseif($Role -eq 'Client'){'KVP-V213-C1'}else{'KVP-V213-C2'}
$privateExists=Test-Path -LiteralPath $PrivateDirectory
if(-not $privateExists) { New-Item -ItemType Directory -Path $PrivateDirectory|Out-Null }
$operatorSid=[Security.Principal.WindowsIdentity]::GetCurrent().User
$acl=[Security.AccessControl.DirectorySecurity]::new();$acl.SetAccessRuleProtection($true,$false);$acl.SetOwner($operatorSid)
foreach($sid in @($operatorSid,[Security.Principal.SecurityIdentifier]::new('S-1-5-18'))) {
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
}
if($privateExists) {
    $existing=Get-Acl -LiteralPath $PrivateDirectory
    if(-not $existing.AreAccessRulesProtected -or $existing.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $operatorSid.Value){throw 'Répertoire privé non reconnu.'}
    foreach($rule in $existing.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
        if($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin @($operatorSid.Value,'S-1-5-18')){throw 'Droits privés trop larges.'}
    }
} else { Set-Acl -LiteralPath $PrivateDirectory -AclObject $acl }
$credentialPath=Join-Path $PrivateDirectory ($Role+'.cred.xml')
if(Test-Path -LiteralPath $credentialPath){throw 'Identité de qualification déjà présente ; aucune rotation implicite.'}
$random='Aa1!'+[Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(24))
$credential=[pscredential]::new('KvpV213Admin',(ConvertTo-SecureString $random -AsPlainText -Force));$random=$null
$credential|Export-Clixml -LiteralPath $credentialPath
$result=Invoke-Command -ComputerName KERMARIA-SRV-01.home.bzh -ArgumentList $Role,$name,$computer,$credential -ScriptBlock {
    param($role,$name,$computer,$credential)
    $ErrorActionPreference='Stop'
    if($env:COMPUTERNAME -ne 'KERMARIA-SRV-01'){throw 'Hôte différent.'}
    $root='F:\KermariaVPN\VM\V213'
    $folder=Join-Path $root $name
    if([IO.Path]::GetFullPath($folder) -cne $folder -or -not $folder.StartsWith($root+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'Cible hors de la campagne.'}
    if((Get-VM -Name $name -ErrorAction SilentlyContinue) -or (Test-Path -LiteralPath $folder)){throw 'VM ou répertoire déjà présent ; état conservé.'}
    $volume=Get-Volume -DriveLetter F
    if($volume.HealthStatus -ne 'Healthy' -or $volume.SizeRemaining -lt 300GB){throw 'Capacité insuffisante.'}
    $iso=if($role -eq 'Server'){'C:\ISO\fr-fr_windows_server_2025_updated_sep_2026_x64_dvd_f69d8ae5.iso'}else{'C:\ISO\fr-fr_windows_11_business_editions_version_25h2_updated_july_2026_x64_dvd_71bc1fef.iso'}
    $expected=if($role -eq 'Server'){'52519F61D7FAD63B690F0437D5613A00069BD7E4DB239219C8A584E37EA678D7'}else{'2F11A0D7698209DB2D3D78C66DF53FE571433B5E7604E02578F103E772A378D3'}
    if((Get-FileHash -LiteralPath $iso).Hash -ne $expected){throw 'Média modifié.'}
    $imageDisk=Get-DiskImage -ImagePath $iso
    if(-not $imageDisk.Attached){throw 'Média de qualification non monté.'}
    $wim=($imageDisk|Get-Volume).DriveLetter+':\sources\install.wim'
    $index=if($role -eq 'Server'){2}else{5}
    $image=Get-WindowsImage -ImagePath $wim -Index $index
    if(($role -eq 'Server' -and $image.EditionId -ne 'ServerStandard') -or ($role -ne 'Server' -and $image.EditionId -ne 'Professional')){throw 'Édition Windows différente.'}
    $letters=@('W','X','Y','Z')|Where-Object {-not(Get-Volume -DriveLetter $_ -ErrorAction SilentlyContinue) -and -not(Get-PSDrive -Name $_ -ErrorAction SilentlyContinue)}
    if($letters.Count -lt 2){throw 'Lettres libres insuffisantes.'}
    $efiLetter=$letters[0];$osLetter=$letters[1]
    New-Item -ItemType Directory -Path $folder|Out-Null
    & icacls.exe $folder /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'|Out-Null
    if($LASTEXITCODE -ne 0){throw 'Protection VM non appliquée.'}
    $diskPath=Join-Path $folder 'system.vhdx'
    New-VHD -Path $diskPath -Dynamic -SizeBytes 80GB|Out-Null
    $mounted=Mount-VHD -Path $diskPath -Passthru
    try {
        $disk=$mounted|Get-Disk
        if($disk.IsBoot -or $disk.IsSystem -or $disk.PartitionStyle -ne 'RAW' -or $disk.Size -ne 80GB -or $disk.BusType -ne 'File Backed Virtual'){throw 'Disque monté inattendu.'}
        Initialize-Disk -Number $disk.Number -PartitionStyle GPT|Out-Null
        New-Partition -DiskNumber $disk.Number -Size 260MB -GptType '{C12A7328-F81F-11D2-BA4B-00A0C93EC93B}' -DriveLetter $efiLetter|Format-Volume -FileSystem FAT32 -NewFileSystemLabel 'KVP_V213_EFI' -Confirm:$false|Out-Null
        New-Partition -DiskNumber $disk.Number -Size 16MB -GptType '{E3C9E316-0B5C-4DB8-817D-F92DF00215AE}'|Out-Null
        New-Partition -DiskNumber $disk.Number -UseMaximumSize -DriveLetter $osLetter|Format-Volume -FileSystem NTFS -NewFileSystemLabel 'KVP_V213_OS' -Confirm:$false|Out-Null
        $osRoot=$osLetter+':\'
        & dism.exe /English /Apply-Image ("/ImageFile:$wim") ("/Index:$index") ("/ApplyDir:$osRoot") /CheckIntegrity|Out-Null
        if($LASTEXITCODE -ne 0){throw "Application de l'image Windows échouée."}
        $password=$credential.GetNetworkCredential().Password
        $answer=@"
<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
 <settings pass="specialize"><component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS"><ComputerName>$computer</ComputerName><TimeZone>Romance Standard Time</TimeZone></component></settings>
 <settings pass="oobeSystem"><component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS"><OOBE><HideEULAPage>true</HideEULAPage><HideOnlineAccountScreens>true</HideOnlineAccountScreens><HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE><ProtectYourPC>1</ProtectYourPC></OOBE><UserAccounts><AdministratorPassword><Value>$password</Value><PlainText>true</PlainText></AdministratorPassword><LocalAccounts><LocalAccount wcm:action="add"><Name>KvpV213Admin</Name><DisplayName>Kermaria V213 qualification</DisplayName><Group>Administrators</Group><Password><Value>$password</Value><PlainText>true</PlainText></Password></LocalAccount></LocalAccounts></UserAccounts></component></settings>
</unattend>
"@
        $panther=Join-Path $osRoot 'Windows\Panther';New-Item -ItemType Directory -Path $panther -Force|Out-Null
        $answerPath=Join-Path $panther 'unattend.xml'
        [IO.File]::WriteAllText($answerPath,$answer,[Text.UTF8Encoding]::new($false));$answer=$null;$password=$null
        $answerAcl=[Security.AccessControl.FileSecurity]::new();$answerAcl.SetAccessRuleProtection($true,$false)
        foreach($sid in @('S-1-5-18','S-1-5-32-544')){$answerAcl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid),'FullControl','Allow'))}
        Set-Acl -LiteralPath $answerPath -AclObject $answerAcl
        & bcdboot.exe (Join-Path $osRoot 'Windows') /s ($efiLetter+':') /f UEFI|Out-Null
        if($LASTEXITCODE -ne 0){throw 'Préparation UEFI échouée.'}
    } finally { Dismount-VHD -Path $diskPath }
    $vm=New-VM -Name $name -Generation 2 -MemoryStartupBytes 4GB -Path $folder -NoVHD
    Set-VM -VM $vm -ProcessorCount 2 -AutomaticCheckpointsEnabled $false -CheckpointType Standard -AutomaticStartAction Nothing -AutomaticStopAction ShutDown
    Get-VMNetworkAdapter -VM $vm|Remove-VMNetworkAdapter
    Add-VMHardDiskDrive -VM $vm -Path $diskPath
    Set-VMKeyProtector -VM $vm -NewLocalKeyProtector;Enable-VMTPM -VM $vm
    Set-VMFirmware -VM $vm -EnableSecureBoot On -SecureBootTemplate MicrosoftWindows
    if((Get-VMFirmware -VM $vm).SecureBoot -ne 'On' -or -not(Get-VMSecurity -VM $vm).TpmEnabled -or @(Get-VMNetworkAdapter -VM $vm).Count){throw 'Isolation ou protections non confirmées.'}
    Start-VM -VM $vm
    [pscustomobject]@{utc=[DateTimeOffset]::UtcNow.ToString('o');role=$role;name=$name;computer=$computer;id=$vm.Id;disk=$diskPath;isoSha256=$expected;imageIndex=$index;imageVersion=$image.Version.ToString();secureBoot='On';tpm=$true;networkAdapters=0;freshImage=$true;checkpointRestored=$false;answerFileProtected=$true;state=(Get-VM -Id $vm.Id).State.ToString()}
}
if(-not(Test-Path -LiteralPath $EvidenceDirectory)){New-Item -ItemType Directory -Path $EvidenceDirectory|Out-Null}
$result|ConvertTo-Json -Depth 5|Set-Content -LiteralPath (Join-Path $EvidenceDirectory ('vm-created-'+$Role+'.json')) -Encoding utf8
$result|ConvertTo-Json -Depth 5
