[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Server','Client','Peer')][string]$Role,
    [Parameter(Mandatory)][string]$EvidenceDirectory
)
$ErrorActionPreference = 'Stop'
$hostname = 'KERMARIA-SRV-01.home.bzh'
$computer = 'KVP-P0-' + $Role.ToUpperInvariant()
$name = 'KVP-SSL-P0-' + $Role.ToUpperInvariant()
$privateRoot = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KermariaQualification-SSL-P0'
$operator = [Security.Principal.WindowsIdentity]::GetCurrent().User
$system = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
if (-not (Test-Path -LiteralPath $privateRoot)) {
    $security = [Security.AccessControl.DirectorySecurity]::new()
    $security.SetAccessRuleProtection($true, $false)
    $security.SetOwner($operator)
    foreach ($sid in @($operator, $system)) {
        $security.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
    }
    [System.IO.FileSystemAclExtensions]::Create([IO.DirectoryInfo]::new($privateRoot), $security)
}
$item = Get-Item -LiteralPath $privateRoot
$acl = Get-Acl -LiteralPath $privateRoot
if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
    -not $acl.AreAccessRulesProtected -or $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $operator.Value -or
    ($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object {
        $_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin @($operator.Value, $system.Value)
    })) {
    throw 'Stockage DPAPI du banc non reconnu.'
}
$credentialPath = Join-Path $privateRoot "$Role.cred.xml"
if (-not (Test-Path -LiteralPath $credentialPath)) {
    $password = 'Aa1!' + [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(24))
    $credential = [pscredential]::new("$computer\KvpP0Admin", (ConvertTo-SecureString $password -AsPlainText -Force))
    $password = $null
    $credential | Export-Clixml -LiteralPath $credentialPath -NoClobber
}
$credentialItem = Get-Item -LiteralPath $credentialPath
$credentialAcl = Get-Acl -LiteralPath $credentialPath
if ($credentialItem.PSIsContainer -or ($credentialItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
    ($credentialAcl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object {
        $_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin @($operator.Value, $system.Value)
    })) {
    throw 'Fichier DPAPI du banc non reconnu.'
}
$credential = Import-Clixml -LiteralPath $credentialPath
if ($credential -isnot [pscredential] -or $credential.UserName -cne "$computer\KvpP0Admin") {
    throw 'Identité locale différente du rôle demandé.'
}

$result = Invoke-Command -ComputerName $hostname -ArgumentList $Role,$name,$computer,$credential -ScriptBlock {
    param($role,$name,$computer,$credential)
    $ErrorActionPreference = 'Stop'
    if ($env:COMPUTERNAME -ne 'KERMARIA-SRV-01') { throw 'Hôte Hyper-V différent.' }
    $root = 'F:\KermariaVPN\VM\SSL-P0'
    $folder = Join-Path $root $name
    $parent = Get-Item -LiteralPath (Split-Path -Parent $root)
    for ($ancestor = $parent; $null -ne $ancestor; $ancestor = $ancestor.Parent) {
        if ($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Stockage Hyper-V redirigé.' }
    }
    if ((Test-Path -LiteralPath $root) -and ((Get-Item -LiteralPath $root).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Répertoire de qualification redirigé.'
    }
    if ((Get-VM -Name $name -ErrorAction SilentlyContinue) -or (Test-Path -LiteralPath $folder)) {
        throw 'VM ou répertoire déjà présent. Examiner la création précédente avant toute reprise.'
    }
    $volume = Get-Volume -DriveLetter F
    $memory = (Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory * 1KB
    $ram = if ($role -eq 'Client') { 6GB } else { 4GB }
    # 3 x 80 Gio de disques, une génération de checkpoints et 120 Gio de marge.
    if ($volume.HealthStatus -ne 'Healthy' -or $volume.SizeRemaining -lt 600GB -or $memory -lt ($ram + 10GB)) {
        throw "Réserve insuffisante pour les VM, leurs checkpoints ou l’hôte."
    }
    $switchMembers = @{
        'KVP-SSL-P0-TRANSPORT' = @('KVP-SSL-P0-CLIENT', 'KVP-SSL-P0-SERVER')
        'KVP-SSL-P0-LAN' = @('KVP-SSL-P0-SERVER', 'KVP-SSL-P0-PEER')
    }
    foreach ($switchName in $switchMembers.Keys) {
        $existing = Get-VMSwitch -Name $switchName -ErrorAction SilentlyContinue
        if ($existing -and ($existing.SwitchType -ne 'Private' -or
            @(Get-VMNetworkAdapter -All | Where-Object {
                $_.SwitchId -eq $existing.Id -and $_.VMName -notin $switchMembers[$switchName]
            }).Count -ne 0)) { throw "Commutateur de banc inattendu : $switchName" }
    }
    $desktopServer = $role -ne 'Client'
    $iso = if ($desktopServer) {
        'C:\ISO\fr-fr_windows_server_2025_updated_sep_2026_x64_dvd_f69d8ae5.iso'
    } else {
        'C:\ISO\fr-fr_windows_11_business_editions_version_25h2_updated_july_2026_x64_dvd_71bc1fef.iso'
    }
    $expected = if ($desktopServer) {
        '52519F61D7FAD63B690F0437D5613A00069BD7E4DB239219C8A584E37EA678D7'
    } else {
        '2F11A0D7698209DB2D3D78C66DF53FE571433B5E7604E02578F103E772A378D3'
    }
    if ((Get-FileHash -LiteralPath $iso).Hash -cne $expected) { throw 'Empreinte du média Windows différente.' }
    $media = Get-DiskImage -ImagePath $iso
    $mountedHere = -not $media.Attached
    if ($mountedHere) { $media = Mount-DiskImage -ImagePath $iso -PassThru }
    try {
        $letter = ($media | Get-Volume).DriveLetter
        if (-not $letter) { throw 'Le volume ISO ne possède pas de lettre.' }
        $wim = $letter + ':\sources\install.wim'
        $index = if ($desktopServer) { 2 } else { 5 }
        $image = Get-WindowsImage -ImagePath $wim -Index $index
        $edition = if ($desktopServer) { 'ServerStandard' } else { 'Professional' }
        if ($image.EditionId -ne $edition) { throw 'Édition Windows différente du rôle de recette.' }
        $letters = @('W','X','Y','Z') | Where-Object {
            -not (Get-Volume -DriveLetter $_ -ErrorAction SilentlyContinue) -and
            -not (Get-PSDrive -Name $_ -ErrorAction SilentlyContinue)
        }
        if ($letters.Count -lt 2) { throw 'Deux lettres libres sont nécessaires pour préparer le VHDX.' }
        New-Item -ItemType Directory -Path $root -Force | Out-Null
        New-Item -ItemType Directory -Path $folder | Out-Null
        & icacls.exe $folder /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Protection du répertoire VM non appliquée.' }
        $diskPath = Join-Path $folder 'system.vhdx'
        New-VHD -Path $diskPath -Dynamic -SizeBytes 80GB | Out-Null
        $mounted = Mount-VHD -Path $diskPath -Passthru
        try {
            $disk = $mounted | Get-Disk
            if ($disk.IsBoot -or $disk.IsSystem -or $disk.PartitionStyle -ne 'RAW' -or
                $disk.Size -ne 80GB -or $disk.BusType -ne 'File Backed Virtual') { throw 'Disque monté inattendu.' }
            Initialize-Disk -Number $disk.Number -PartitionStyle GPT | Out-Null
            New-Partition -DiskNumber $disk.Number -Size 260MB -GptType '{C12A7328-F81F-11D2-BA4B-00A0C93EC93B}' -DriveLetter $letters[0] |
                Format-Volume -FileSystem FAT32 -NewFileSystemLabel 'KVP_P0_EFI' -Confirm:$false | Out-Null
            New-Partition -DiskNumber $disk.Number -Size 16MB -GptType '{E3C9E316-0B5C-4DB8-817D-F92DF00215AE}' | Out-Null
            New-Partition -DiskNumber $disk.Number -UseMaximumSize -DriveLetter $letters[1] |
                Format-Volume -FileSystem NTFS -NewFileSystemLabel 'KVP_P0_OS' -Confirm:$false | Out-Null
            $osRoot = $letters[1] + ':\'
            & dism.exe /English /Apply-Image "/ImageFile:$wim" "/Index:$index" "/ApplyDir:$osRoot" /CheckIntegrity | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "Application de l’image Windows échouée." }
            $panther = Join-Path $osRoot 'Windows\Panther'
            New-Item -ItemType Directory -Path $panther -Force | Out-Null
            $answerPath = Join-Path $panther 'unattend.xml'
            New-Item -ItemType File -Path $answerPath | Out-Null
            $answerAcl = [Security.AccessControl.FileSecurity]::new()
            $answerAcl.SetAccessRuleProtection($true,$false)
            foreach ($sid in @('S-1-5-18','S-1-5-32-544')) {
                $answerAcl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
                    [Security.Principal.SecurityIdentifier]::new($sid),'FullControl','Allow'))
            }
            Set-Acl -LiteralPath $answerPath -AclObject $answerAcl
            $setupPassword = [Security.SecurityElement]::Escape($credential.GetNetworkCredential().Password)
            $answer = @"
<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
 <settings pass="specialize"><component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS"><ComputerName>$computer</ComputerName><TimeZone>Romance Standard Time</TimeZone></component></settings>
 <settings pass="oobeSystem">
  <component name="Microsoft-Windows-International-Core" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS"><InputLocale>fr-FR</InputLocale><SystemLocale>fr-FR</SystemLocale><UILanguage>fr-FR</UILanguage><UserLocale>fr-FR</UserLocale></component>
  <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS"><OOBE><HideEULAPage>true</HideEULAPage><HideOnlineAccountScreens>true</HideOnlineAccountScreens><HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE><ProtectYourPC>1</ProtectYourPC></OOBE><UserAccounts><AdministratorPassword><Value>$setupPassword</Value><PlainText>true</PlainText></AdministratorPassword><LocalAccounts><LocalAccount wcm:action="add"><Name>KvpP0Admin</Name><DisplayName>Kermaria P0 qualification</DisplayName><Group>Administrators</Group><Password><Value>$setupPassword</Value><PlainText>true</PlainText></Password></LocalAccount></LocalAccounts></UserAccounts></component>
 </settings>
</unattend>
"@
            [IO.File]::WriteAllText($answerPath, $answer, [Text.UTF8Encoding]::new($false))
            $answer = $null
            $setupPassword = $null
            & bcdboot.exe (Join-Path $osRoot 'Windows') /s ($letters[0] + ':') /f UEFI | Out-Null
            if ($LASTEXITCODE -ne 0) { throw 'Préparation UEFI échouée.' }
        } finally {
            Dismount-VHD -Path $diskPath
        }
    } finally {
        if ($mountedHere) { Dismount-DiskImage -ImagePath $iso | Out-Null }
    }
    foreach ($switchName in $switchMembers.Keys) {
        if (-not (Get-VMSwitch -Name $switchName -ErrorAction SilentlyContinue)) {
            New-VMSwitch -Name $switchName -SwitchType Private | Out-Null
        }
    }
    $firstSwitch = if ($role -eq 'Peer') { 'KVP-SSL-P0-LAN' } else { 'KVP-SSL-P0-TRANSPORT' }
    $vm = New-VM -Name $name -Generation 2 -MemoryStartupBytes $ram -Path $folder -VHDPath $diskPath -SwitchName $firstSwitch
    Set-VM -VM $vm -ProcessorCount 2 -AutomaticCheckpointsEnabled $false -CheckpointType Standard -AutomaticStartAction Nothing -AutomaticStopAction ShutDown
    Get-VMNetworkAdapter -VM $vm | Rename-VMNetworkAdapter -NewName $(if ($role -eq 'Peer') { 'LAN' } else { 'Transport' })
    if ($role -eq 'Server') { Add-VMNetworkAdapter -VM $vm -Name LAN -SwitchName 'KVP-SSL-P0-LAN' }
    Set-VMKeyProtector -VM $vm -NewLocalKeyProtector
    Enable-VMTPM -VM $vm
    Set-VMFirmware -VM $vm -EnableSecureBoot On -SecureBootTemplate MicrosoftWindows -FirstBootDevice (Get-VMHardDiskDrive -VM $vm)
    $adapters = @(Get-VMNetworkAdapter -VM $vm)
    $expectedNicCount = if ($role -eq 'Server') { 2 } else { 1 }
    if ((Get-VMFirmware -VM $vm).SecureBoot -ne 'On' -or -not (Get-VMSecurity -VM $vm).TpmEnabled -or
        $adapters.Count -ne $expectedNicCount -or
        @($adapters | Where-Object { (Get-VMSwitch -Id $_.SwitchId).SwitchType -ne 'Private' }).Count -ne 0) {
        throw 'Isolation ou protections de la VM non confirmées.'
    }
    Start-VM -VM $vm
    $adapters = @(Get-VMNetworkAdapter -VM $vm)
    [pscustomobject]@{
        utc = [DateTimeOffset]::UtcNow.ToString('o'); role = $role; name = $name; computer = $computer; id = $vm.Id
        disk = $diskPath; isoSha256 = $expected; imageIndex = $index; imageVersion = $image.Version.ToString()
        edition = $edition; secureBoot = 'On'; tpm = $true; fixedMemoryGiB = $ram/1GB; cpu = 2
        networkAdapters = @($adapters | Select-Object Name,SwitchName,SwitchId,MacAddress)
        freshImage = $true; answerFileProtected = $true; state = (Get-VM -Id $vm.Id).State.ToString()
    }
}
New-Item -ItemType Directory -Path $EvidenceDirectory -Force | Out-Null
$result | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $EvidenceDirectory "vm-created-$Role.json") -Encoding utf8
$result | ConvertTo-Json -Depth 6
