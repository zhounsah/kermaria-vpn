$ErrorActionPreference='Stop'
$roles=@(
    [pscustomobject]@{Role='QUAL';VmId=[guid]'40900de7-8bf6-434e-8575-e626c52ecd14';VmName='KVP-P10-NDIS-QUAL-01';Guest='KVP-P10-NDISQ1';Cred='KVPNDISQual.cred.xml';Switch=[guid]'b1d46dbf-e293-474a-a455-07abfa885d3d';Instance='ROOT\DEVGEN\{E1990899-7114-4F41-849B-3DEDF0E56199}';SysHash='178BFB042BEDAF3BC8A8947DDFAC767A264BE54FAB8B73A68FB0E4CC683C5D7E'},
    [pscustomobject]@{Role='C2';VmId=[guid]'69cc8775-23ae-4651-90e7-1804cf8ad68b';VmName='KVP-P10D-C2-DISPOSABLE-20261104';Guest='KVP-P10D-C2';Cred='KVPC2Disposable.cred.xml';Switch=[guid]'f0e42b40-096d-4807-aa63-e3dc077f5a96';Instance='ROOT\DEVGEN\{7BE5C70E-7AA8-C14A-B9DF-FED88F087314}';SysHash='99BA3F191D22E902A649D56FBB47F3EB6626CA6337A6B91FEC60513BCC97E267'}
)
$result=@(foreach($role in $roles){
    $cred=Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA ('KermariaVPN\'+$role.Cred))
    Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $cred,$role -ScriptBlock {
        param($cred,$role)
        $vm=Get-VM -Id $role.VmId
        $nics=@(Get-VMNetworkAdapter -VM $vm)
        if($vm.Name -ne $role.VmName -or $vm.State -ne 'Running' -or @($nics|Where-Object SwitchId -eq $role.Switch).Count -ne 1){throw 'VM/switch mismatch'}
        Invoke-Command -VMId $vm.Id -Credential $cred -ArgumentList $role -ScriptBlock {
            param($role)
            $ErrorActionPreference='Stop'
            if($env:COMPUTERNAME -ne $role.Guest){throw 'Guest mismatch'}
            $pnp=Get-PnpDevice -InstanceId $role.Instance
            $driver=Get-CimInstance Win32_SystemDriver -Filter "Name='KermariaVpnLab'"
            $service=Get-CimInstance Win32_Service -Filter "Name='KermariaVpnLabAgent'"
            if($pnp.Status -ne 'OK' -or $driver.State -ne 'Running' -or (Get-FileHash $driver.PathName -Algorithm SHA256).Hash -ne $role.SysHash -or $service.State -ne 'Stopped' -or $service.StartName -ne 'LocalSystem'){throw 'PnP/driver/service mismatch'}
            $reg='HKLM:\SYSTEM\CurrentControlSet\Services\KermariaVpnLabAgent'
            $item=Get-Item $reg
            $envValues=@($item.GetValue('Environment',[string[]]@(),[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames))
            $envKind=if($item.GetValueNames() -contains 'Environment'){$item.GetValueKind('Environment').ToString()}else{'Absent'}
            $image=$item.GetValue('ImagePath',$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            $imageKind=$item.GetValueKind('ImagePath').ToString()
            $profile='C:\ProgramData\KermariaVPN\MVP-20261104-1615\profiles.json'
            $exe='C:\LAB_ONLY\KVP-AGENT-mvp-20261104-1615\package\Kermaria.Agent.exe'
            [pscustomobject]@{Role=$role.Role;Guest=$env:COMPUTERNAME;Utc=[DateTime]::UtcNow.ToString('o');VMId=$role.VmId.ToString();Service=$service|Select-Object Name,State,StartName,StartMode,PathName;ImagePath=$image;ImageKind=$imageKind;EnvironmentKind=$envKind;Environment=$envValues;DriverPath=$driver.PathName;DriverHash=(Get-FileHash $driver.PathName -Algorithm SHA256).Hash;PnP=$pnp|Select-Object InstanceId,Status;ProfileHash=(Get-FileHash $profile -Algorithm SHA256).Hash;AgentHash=(Get-FileHash $exe -Algorithm SHA256).Hash;DefaultRoutes=@(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue|Select-Object DestinationPrefix,NextHop);IPv4=@(Get-NetIPAddress -AddressFamily IPv4|Where-Object IPAddress -like '198.18.*'|Select-Object InterfaceAlias,IPAddress)}
        }
    }
})
$result|ConvertTo-Json -Depth 8|Set-Content -LiteralPath (Join-Path $PSScriptRoot 'service-baseline-mvp.json') -Encoding utf8
$result|Select-Object Role,Guest,Service,ImagePath,ImageKind,EnvironmentKind,Environment,DriverHash,ProfileHash,AgentHash,DefaultRoutes,IPv4|ConvertTo-Json -Depth 7
