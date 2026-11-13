$ErrorActionPreference='Stop'
$baseline=@(Get-Content -LiteralPath (Join-Path $PSScriptRoot 'service-baseline-mvp.json') -Raw|ConvertFrom-Json)
$roles=@(
    [pscustomobject]@{Role='QUAL';VmId=[guid]'40900de7-8bf6-434e-8575-e626c52ecd14';VmName='KVP-P10-NDIS-QUAL-01';Guest='KVP-P10-NDISQ1';Cred='KVPNDISQual.cred.xml';Switch=[guid]'b1d46dbf-e293-474a-a455-07abfa885d3d';Instance='ROOT\DEVGEN\{E1990899-7114-4F41-849B-3DEDF0E56199}';SysHash='178BFB042BEDAF3BC8A8947DDFAC767A264BE54FAB8B73A68FB0E4CC683C5D7E';ProfileHash='6D702565921590D45273937DFC39B05BBAF7BB2348534BEBDAC2230166F7A9AE'},
    [pscustomobject]@{Role='C2';VmId=[guid]'69cc8775-23ae-4651-90e7-1804cf8ad68b';VmName='KVP-P10D-C2-DISPOSABLE-20261104';Guest='KVP-P10D-C2';Cred='KVPC2Disposable.cred.xml';Switch=[guid]'f0e42b40-096d-4807-aa63-e3dc077f5a96';Instance='ROOT\DEVGEN\{7BE5C70E-7AA8-C14A-B9DF-FED88F087314}';SysHash='99BA3F191D22E902A649D56FBB47F3EB6626CA6337A6B91FEC60513BCC97E267';ProfileHash='9FD0C6F7E431C0BD0194A6AD4043290529AAB55E3F364B3EE95094E8588F0D3E'}
)
$result=@(foreach($role in $roles){
    $before=@($baseline|Where-Object Role -eq $role.Role)
    if($before.Count -ne 1){throw 'Baseline role missing'}
    $cred=Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA ('KermariaVPN\'+$role.Cred))
    Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $cred,$role,$before[0] -ScriptBlock {
        param($cred,$role,$before)
        $vm=Get-VM -Id $role.VmId
        $nics=@(Get-VMNetworkAdapter -VM $vm)
        if($vm.Name -ne $role.VmName -or $vm.State -ne 'Running' -or @($nics|Where-Object SwitchId -eq $role.Switch).Count -ne 1){throw 'VM/switch mismatch'}
        Invoke-Command -VMId $vm.Id -Credential $cred -ArgumentList $role,$before -ScriptBlock {
            param($role,$before)
            $ErrorActionPreference='Stop'
            if($env:COMPUTERNAME -ne $role.Guest -or $before.VMId -ne $role.VmId.ToString()){throw 'Guest/baseline mismatch'}
            $pnp=Get-PnpDevice -InstanceId $role.Instance
            $driver=Get-CimInstance Win32_SystemDriver -Filter "Name='KermariaVpnLab'"
            $service=Get-CimInstance Win32_Service -Filter "Name='KermariaVpnLabAgent'"
            if($pnp.Status -ne 'OK' -or $driver.State -ne 'Running' -or (Get-FileHash $driver.PathName -Algorithm SHA256).Hash -ne $role.SysHash -or $service.State -ne 'Stopped' -or $service.StartName -ne 'LocalSystem'){throw 'Driver/service mismatch'}
            if(@(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count){throw 'Default route present'}
            $profile='C:\ProgramData\KermariaVPN\MVP-20261104-1615\profiles.json'
            $exe='C:\LAB_ONLY\KVP-AGENT-mvp-20261104-1615\package\Kermaria.Agent.exe'
            if((Get-FileHash $profile -Algorithm SHA256).Hash -ne $role.ProfileHash -or (Get-FileHash $exe -Algorithm SHA256).Hash -ne 'BAF5EDF4F8B53D09AFCB58ABAA7A2EDE586E6C53E5B1E7DF822F26118AFC56C0'){throw 'Profile/agent hash mismatch'}
            $validation=@(& $exe --validate-pilot-profiles $profile 2>&1)
            if($LASTEXITCODE -ne 0 -or (($validation|Out-String) -notmatch '"readiness":"ready"')){throw 'Profile not ready'}
            $reg='HKLM:\SYSTEM\CurrentControlSet\Services\KermariaVpnLabAgent'
            $item=Get-Item $reg
            $currentImage=$item.GetValue('ImagePath',$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            $currentEnv=@($item.GetValue('Environment',[string[]]@(),[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames))
            if($currentImage -cne $before.ImagePath -or $item.GetValueKind('ImagePath').ToString() -ne $before.ImageKind -or $item.GetValueKind('Environment').ToString() -ne $before.EnvironmentKind -or ($currentEnv -join [char]10) -cne (@($before.Environment) -join [char]10)){throw 'SCM baseline drift'}
            $newImage='"'+$exe+'" --service-lab'
            $newEnv=[string[]]@('KVPN_LAB_PILOT=LAB_ONLY','KVPN_LAB_PILOT_PROFILE_FILE='+$profile)
            $writable=[Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Services\KermariaVpnLabAgent',$true)
            if($null -eq $writable){throw 'SCM key not writable'}
            try {
                $writable.SetValue('ImagePath',$newImage,[Microsoft.Win32.RegistryValueKind]::ExpandString)
                $writable.SetValue('Environment',$newEnv,[Microsoft.Win32.RegistryValueKind]::MultiString)
            } finally { $writable.Dispose() }
            $after=Get-Item $reg
            if($after.GetValue('ImagePath',$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) -cne $newImage -or (@($after.GetValue('Environment')) -join [char]10) -cne ($newEnv -join [char]10)){throw 'SCM write verification failed'}
            [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');Role=$role.Role;Guest=$env:COMPUTERNAME;OldImage=$currentImage;OldEnvironment=$currentEnv;NewImage=$newImage;NewEnvironment=$newEnv;ProfileValidation=$validation;DriverHash=(Get-FileHash $driver.PathName -Algorithm SHA256).Hash;DefaultRouteCount=@(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count;ServiceState=(Get-Service KermariaVpnLabAgent).Status.ToString()}
        }
    }
})
$result|ConvertTo-Json -Depth 7|Set-Content -LiteralPath (Join-Path $PSScriptRoot 'service-configured-mvp.json') -Encoding utf8
$result|Select-Object Utc,Role,Guest,NewImage,NewEnvironment,ProfileValidation,DriverHash,DefaultRouteCount,ServiceState|ConvertTo-Json -Depth 5
