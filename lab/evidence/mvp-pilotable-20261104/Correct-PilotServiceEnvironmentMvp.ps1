$ErrorActionPreference='Stop'
$roles=@(
    [pscustomobject]@{Role='QUAL';VmId=[guid]'40900de7-8bf6-434e-8575-e626c52ecd14';VmName='KVP-P10-NDIS-QUAL-01';Guest='KVP-P10-NDISQ1';Cred='KVPNDISQual.cred.xml';Switch=[guid]'b1d46dbf-e293-474a-a455-07abfa885d3d';SysHash='178BFB042BEDAF3BC8A8947DDFAC767A264BE54FAB8B73A68FB0E4CC683C5D7E'},
    [pscustomobject]@{Role='C2';VmId=[guid]'69cc8775-23ae-4651-90e7-1804cf8ad68b';VmName='KVP-P10D-C2-DISPOSABLE-20261104';Guest='KVP-P10D-C2';Cred='KVPC2Disposable.cred.xml';Switch=[guid]'f0e42b40-096d-4807-aa63-e3dc077f5a96';SysHash='99BA3F191D22E902A649D56FBB47F3EB6626CA6337A6B91FEC60513BCC97E267'}
)
$result=@(foreach($role in $roles){
    $cred=Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA ('KermariaVPN\'+$role.Cred))
    Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $cred,$role -ScriptBlock {
        param($cred,$role)
        $vm=Get-VM -Id $role.VmId
        if($vm.Name -ne $role.VmName -or $vm.State -ne 'Running' -or @((Get-VMNetworkAdapter -VM $vm)|Where-Object SwitchId -eq $role.Switch).Count -ne 1){throw 'VM/switch mismatch'}
        Invoke-Command -VMId $vm.Id -Credential $cred -ArgumentList $role -ScriptBlock {
            param($role)
            $ErrorActionPreference='Stop'
            if($env:COMPUTERNAME -ne $role.Guest -or (Get-Service KermariaVpnLabAgent).Status -ne 'Stopped'){throw 'Guest/service mismatch'}
            $driver=Get-CimInstance Win32_SystemDriver -Filter "Name='KermariaVpnLab'"
            if($driver.State -ne 'Running' -or (Get-FileHash $driver.PathName -Algorithm SHA256).Hash -ne $role.SysHash -or @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count){throw 'Driver/isolation mismatch'}
            $reg='HKLM:\SYSTEM\CurrentControlSet\Services\KermariaVpnLabAgent'
            $item=Get-Item $reg
            $exe='C:\LAB_ONLY\KVP-AGENT-mvp-20261104-1615\package\Kermaria.Agent.exe'
            $image='"'+$exe+'" --service-lab'
            if($item.GetValue('ImagePath',$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) -cne $image -or (Get-FileHash $exe -Algorithm SHA256).Hash -ne 'BAF5EDF4F8B53D09AFCB58ABAA7A2EDE586E6C53E5B1E7DF822F26118AFC56C0'){throw 'Agent image mismatch'}
            $old=[string[]]@($item.GetValue('Environment'))
            $profile='C:\ProgramData\KermariaVPN\MVP-20261104-1615\profiles.json'
            $broken=[string[]]@('KVPN_LAB_PILOT=LAB_ONLY','KVPN_LAB_PILOT_PROFILE_FILE=',$profile)
            if(($old -join [char]10) -cne ($broken -join [char]10)){throw 'Unexpected environment: no correction'}
            $expected=[string[]]@('KVPN_LAB_PILOT=LAB_ONLY',"KVPN_LAB_PILOT_PROFILE_FILE=$profile")
            $writable=[Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Services\KermariaVpnLabAgent',$true)
            if($null -eq $writable){throw 'SCM key not writable'}
            try {$writable.SetValue('Environment',$expected,[Microsoft.Win32.RegistryValueKind]::MultiString)}finally{$writable.Dispose()}
            $after=[string[]]@((Get-Item $reg).GetValue('Environment'))
            if($after.Count -ne 2 -or ($after -join [char]10) -cne ($expected -join [char]10)){throw 'Corrected environment mismatch'}
            [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');Role=$role.Role;Guest=$env:COMPUTERNAME;OldEnvironment=$old;NewEnvironment=$after;ServiceState=(Get-Service KermariaVpnLabAgent).Status.ToString();DriverHash=(Get-FileHash $driver.PathName -Algorithm SHA256).Hash}
        }
    }
})
$result|ConvertTo-Json -Depth 6|Set-Content -LiteralPath (Join-Path $PSScriptRoot 'service-environment-corrected-mvp.json') -Encoding utf8
$result|Select-Object Role,Guest,OldEnvironment,NewEnvironment,ServiceState,DriverHash|ConvertTo-Json -Depth 4
