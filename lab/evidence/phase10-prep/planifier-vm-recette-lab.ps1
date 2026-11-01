[CmdletBinding()]
param([string]$ComputerName = 'KERMARIA-SRV-01')
$ErrorActionPreference = 'Stop'

# LAB_ONLY read-only inventory. This script cannot create, start or change a VM.
$roles = @(
    [PSCustomObject]@{ Name='KVP-P10-CLIENT-A'; Cpu=2; RamGiB=6; VhdGiB=64; Switches=@('vSwitch-KVP-P10-A'); ControlIp='198.18.10.2/24'; Media='fr-fr_windows_11_business_editions_version_25h2_updated_july_2026_x64_dvd_71bc1fef.iso' },
    [PSCustomObject]@{ Name='KVP-P10-CLIENT-B'; Cpu=2; RamGiB=6; VhdGiB=64; Switches=@('vSwitch-KVP-P10-B'); ControlIp='198.18.20.2/24'; Media='fr-fr_windows_11_business_editions_version_25h2_updated_july_2026_x64_dvd_71bc1fef.iso' },
    [PSCustomObject]@{ Name='KVP-P10-SERVER'; Cpu=4; RamGiB=8; VhdGiB=64; Switches=@('vSwitch-KVP-P10-A','vSwitch-KVP-P10-B'); ControlIp='198.18.10.1/24,198.18.20.1/24'; Media='fr-fr_windows_server_2025_updated_sep_2026_x64_dvd_f69d8ae5.iso' }
)
$result = Invoke-Command -ComputerName $ComputerName -ArgumentList (,$roles) -ScriptBlock {
    param($proposed)
    $vms = @(Get-VM -ErrorAction Stop)
    $switches = @(Get-VMSwitch -ErrorAction Stop)
    $volume = Get-Volume -DriveLetter D -ErrorAction Stop
    $memory = (Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).FreePhysicalMemory
    $targets = foreach ($role in $proposed) {
        $mediaPath = Join-Path 'C:\ISO' $role.Media
        $media = if (Test-Path -LiteralPath $mediaPath -PathType Leaf) { Get-Item -LiteralPath $mediaPath } else { $null }
        [PSCustomObject]@{
            Name = $role.Name
            ExistingVm = [bool]($vms | Where-Object Name -EQ $role.Name)
            ExistingFolder = Test-Path -LiteralPath (Join-Path 'D:\VMs' $role.Name)
            Cpu = $role.Cpu; RamGiB = $role.RamGiB; VhdGiB = $role.VhdGiB
            Switches = @($role.Switches); ControlIp = $role.ControlIp
            MediaPath = $mediaPath; MediaPresent = ($null -ne $media)
            MediaBytes = if ($media) { $media.Length } else { $null }
        }
    }
    $proposedSwitches = @('vSwitch-KVP-P10-A','vSwitch-KVP-P10-B') | ForEach-Object {
        [PSCustomObject]@{ Name=$_; Existing=[bool]($switches | Where-Object Name -EQ $_) }
    }
    [PSCustomObject]@{
        Mode = 'LAB_ONLY_READ_ONLY'; ObservedAt = (Get-Date).ToString('o')
        HyperVHost = $env:COMPUTERNAME; ExistingVmCount = $vms.Count
        RunningVmCount = @($vms | Where-Object State -EQ 'Running').Count
        FreeMemoryMiB = [math]::Round($memory / 1024, 1)
        DiskDFreeGiB = [math]::Round($volume.SizeRemaining / 1GB, 1)
        ExistingPrivateSwitches = @($switches | Where-Object SwitchType -EQ 'Private' | Select-Object Name,Id)
        ProposedSwitches = $proposedSwitches; ProposedVms = @($targets)
        VmCreationAuthorized = $false; DriverInstallationAuthorized = $false
        LicenseVerified = $false; MediaIntegrityVerified = $false
        HVCIOnGuestsVerified = $false; SignedDriverPackageAvailable = $false
    }
}
$result | ConvertTo-Json -Depth 6
