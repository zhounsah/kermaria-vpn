param([Parameter(Mandatory=$true)][pscredential]$GuestCredential,
      [Parameter(Mandatory=$true)][ValidateSet('KVP-P10-WPF-NATIVE-20261105','KVP-P10-SERVER')][string]$VmName)
$ErrorActionPreference = 'Stop'
Invoke-Command -ComputerName KERMARIA-SRV-01.home.bzh -ArgumentList $VmName,$GuestCredential -ScriptBlock {
    param($name,$credential)
    $ErrorActionPreference = 'Stop'
    $expected = @{'KVP-P10-WPF-NATIVE-20261105'='f3449f28-bf6d-44e1-9041-d376dcfae087';'KVP-P10-SERVER'='c31f4734-7a60-4851-8925-a4c70175a0e1'}
    $vm = Get-VM -Name $name
    if ($vm.Id.ToString() -ne $expected[$name] -or $vm.State -ne 'Running') { throw 'VM identity/state mismatch' }
    $adapters = @(Get-VMNetworkAdapter -VM $vm)
    if ($adapters.Count -lt 1) { throw 'No VM adapter' }
    foreach ($nic in $adapters) { if ((Get-VMSwitch -Id $nic.SwitchId).SwitchType -ne 'Private') { throw 'Non-private switch' } }
    $guest = Invoke-Command -VMId $vm.Id -Credential $credential -ScriptBlock {
        $ErrorActionPreference = 'Stop'
        $os = Get-CimInstance Win32_OperatingSystem
        [pscustomobject]@{
            Computer=$env:COMPUTERNAME; OS=$os.Caption; Build=$os.BuildNumber; Architecture=$os.OSArchitecture
            FreeBytes=(Get-Volume -DriveLetter C).SizeRemaining; SecureBoot=Confirm-SecureBootUEFI
            DefaultRoutes=@(Get-NetRoute | Where-Object DestinationPrefix -in @('0.0.0.0/0','::/0') | Select-Object DestinationPrefix,InterfaceIndex,NextHop)
            Routes=@(Get-NetRoute | Sort-Object InterfaceIndex,DestinationPrefix | Select-Object DestinationPrefix,InterfaceIndex,NextHop,RouteMetric)
            Adapters=@(Get-NetAdapter | Sort-Object ifIndex | Select-Object InterfaceDescription,Status,MacAddress,ifIndex)
            Services=@(Get-Service | Where-Object Name -match 'OpenVPN|Kermaria|RemoteAccess|IKEEXT' | ForEach-Object { [pscustomobject]@{Name=$_.Name;Status=[string]$_.Status;StartType=[string]$_.StartType} })
            CommunityPresent=Test-Path 'C:\Program Files\OpenVPN\bin\openvpn.exe'
            ConnectPresent=Test-Path 'C:\Program Files\OpenVPN Connect'
            PendingReboot=(Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending')
        }
    }
    [pscustomobject]@{
        ObservedAtUtc=[datetime]::UtcNow.ToString('o'); VmName=$vm.Name; VmId=[string]$vm.Id
        Generation=$vm.Generation; State=[string]$vm.State; SecureBoot=[string](Get-VMFirmware -VM $vm).SecureBoot
        Checkpoints=@(Get-VMSnapshot -VM $vm | Select-Object Name,Id,CreationTime)
        Topology=@($adapters | ForEach-Object { $s=Get-VMSwitch -Id $_.SwitchId; [pscustomobject]@{SwitchName=$s.Name;SwitchId=[string]$s.Id;Type=[string]$s.SwitchType;MacAddress=$_.MacAddress} })
        Storage=@(Get-VMHardDiskDrive -VM $vm | ForEach-Object { $d=Get-VHD -Path $_.Path; $v=Get-Volume -FilePath $_.Path; [pscustomobject]@{Capacity=$d.Size;FileSize=$d.FileSize;Type=[string]$d.VhdType;HostFreeBytes=$v.SizeRemaining;Health=[string]$v.HealthStatus} })
        Guest=$guest | Select-Object * -ExcludeProperty PSComputerName,RunspaceId,PSShowComputerName
    }
} | Select-Object * -ExcludeProperty PSComputerName,RunspaceId,PSShowComputerName
