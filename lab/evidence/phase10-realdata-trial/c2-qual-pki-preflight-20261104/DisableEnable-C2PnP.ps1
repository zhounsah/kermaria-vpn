$ErrorActionPreference='Stop'
$cred=Import-Clixml (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPC2Disposable.cred.xml')
$result=Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $cred -ScriptBlock {
    param($cred)
    $vm=Get-VM -Id ([guid]'69cc8775-23ae-4651-90e7-1804cf8ad68b')
    if($vm.Name -ne 'KVP-P10D-C2-DISPOSABLE-20261104' -or $vm.State -ne 'Running'){throw 'C2 VM mismatch'}
    $checkpoint=Get-VMSnapshot -VM $vm|Where-Object Id -eq ([guid]'c64ff38c-d29f-41be-8496-582400930922')
    if(@($checkpoint).Count -ne 1){throw 'Verified rollback checkpoint missing'}
    $nic=Get-VMNetworkAdapter -VM $vm
    if(@($nic).Count -ne 1 -or $nic.SwitchId -ne ([guid]'f0e42b40-096d-4807-aa63-e3dc077f5a96')){throw 'C2 transport switch mismatch'}
    Invoke-Command -VMId $vm.Id -Credential $cred -ScriptBlock {
        $ErrorActionPreference='Stop'
        if($env:COMPUTERNAME -ne 'KVP-P10D-C2'){throw 'C2 guest mismatch'}
        $instance='ROOT\DEVGEN\{7BE5C70E-7AA8-C14A-B9DF-FED88F087314}'
        $before=Get-PnpDevice -InstanceId $instance
        $service=Get-CimInstance Win32_Service -Filter "Name='KermariaVpnLabAgent'"
        $driver=Get-CimInstance Win32_SystemDriver -Filter "Name='KermariaVpnLab'"
        $adapter=Get-NetAdapter -InterfaceIndex 10
        if($before.Status -ne 'OK' -or $service.State -ne 'Stopped' -or $driver.State -ne 'Running' -or $adapter.MacAddress -ne 'BA-E8-34-21-9C-57' -or $adapter.Status -ne 'Disconnected'){throw 'C2 lifecycle preflight mismatch'}
        $sys=$driver.PathName
        if((Get-FileHash $sys -Algorithm SHA256).Hash -ne '99BA3F191D22E902A649D56FBB47F3EB6626CA6337A6B91FEC60513BCC97E267'){throw 'Installed SYS hash mismatch'}
        $start=[DateTime]::UtcNow
        $disableOut=@(pnputil.exe /disable-device $instance 2>&1)
        $disableCode=$LASTEXITCODE
        Start-Sleep -Seconds 3
        $disabled=Get-PnpDevice -InstanceId $instance -ErrorAction SilentlyContinue
        $disabledAdapter=Get-NetAdapter -InterfaceIndex 10 -ErrorAction SilentlyContinue
        $enableOut=@()
        $enableCode=$null
        if($disableCode -eq 0){
            $enableOut=@(pnputil.exe /enable-device $instance 2>&1)
            $enableCode=$LASTEXITCODE
            Start-Sleep -Seconds 4
        }
        $after=Get-PnpDevice -InstanceId $instance -ErrorAction SilentlyContinue
        $driverAfter=Get-CimInstance Win32_SystemDriver -Filter "Name='KermariaVpnLab'"
        $adapterAfter=Get-NetAdapter -InterfaceIndex 10 -ErrorAction SilentlyContinue
        $events=@(Get-WinEvent -FilterHashtable @{LogName='System';StartTime=$start} -ErrorAction SilentlyContinue|Where-Object { $_.ProviderName -like '*Kernel-PnP*' -or $_.ProviderName -like '*NDIS*' }|Select-Object TimeCreated,ProviderName,Id,LevelDisplayName,Message)
        [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');StartUtc=$start.ToString('o');Guest=$env:COMPUTERNAME;Instance=$instance;DisableCode=$disableCode;DisableOutput=$disableOut;Disabled=($disabled|Select-Object InstanceId,Status,Problem);DisabledAdapter=($disabledAdapter|Select-Object Name,ifIndex,MacAddress,Status);EnableCode=$enableCode;EnableOutput=$enableOut;After=($after|Select-Object InstanceId,Status,Problem);DriverAfter=($driverAfter|Select-Object Name,State);AdapterAfter=($adapterAfter|Select-Object Name,ifIndex,MacAddress,Status);SysHashAfter=(Get-FileHash $sys -Algorithm SHA256).Hash;SystemEvents=$events}
    }
}
$result|ConvertTo-Json -Depth 8|Set-Content -LiteralPath (Join-Path $PSScriptRoot 'c2-pnp-disable-enable-result.json') -Encoding utf8
$result|Select-Object Utc,DisableCode,Disabled,EnableCode,After,DriverAfter,AdapterAfter,SysHashAfter,@{N='SystemEventCount';E={@($_.SystemEvents).Count}}|ConvertTo-Json -Depth 6
