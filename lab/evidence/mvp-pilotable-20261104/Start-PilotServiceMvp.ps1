param([Parameter(Mandatory=$true)][ValidateSet('QUAL','C2')][string]$Role)
$ErrorActionPreference='Stop'
$cfg=if($Role -eq 'QUAL'){
    [pscustomobject]@{VmId=[guid]'40900de7-8bf6-434e-8575-e626c52ecd14';VmName='KVP-P10-NDIS-QUAL-01';Guest='KVP-P10-NDISQ1';Cred='KVPNDISQual.cred.xml';Switch=[guid]'b1d46dbf-e293-474a-a455-07abfa885d3d';SysHash='178BFB042BEDAF3BC8A8947DDFAC767A264BE54FAB8B73A68FB0E4CC683C5D7E';ProfileHash='6D702565921590D45273937DFC39B05BBAF7BB2348534BEBDAC2230166F7A9AE'}
}else{
    [pscustomobject]@{VmId=[guid]'69cc8775-23ae-4651-90e7-1804cf8ad68b';VmName='KVP-P10D-C2-DISPOSABLE-20261104';Guest='KVP-P10D-C2';Cred='KVPC2Disposable.cred.xml';Switch=[guid]'f0e42b40-096d-4807-aa63-e3dc077f5a96';SysHash='99BA3F191D22E902A649D56FBB47F3EB6626CA6337A6B91FEC60513BCC97E267';ProfileHash='9FD0C6F7E431C0BD0194A6AD4043290529AAB55E3F364B3EE95094E8588F0D3E'}
}
$cred=Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA ('KermariaVPN\'+$cfg.Cred))
$result=Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $cred,$cfg,$Role -ScriptBlock {
    param($cred,$cfg,$role)
    $vm=Get-VM -Id $cfg.VmId
    if($vm.Name -ne $cfg.VmName -or $vm.State -ne 'Running' -or @((Get-VMNetworkAdapter -VM $vm)|Where-Object SwitchId -eq $cfg.Switch).Count -ne 1){throw 'VM/switch mismatch'}
    Invoke-Command -VMId $vm.Id -Credential $cred -ArgumentList $cfg,$role -ScriptBlock {
        param($cfg,$role)
        $ErrorActionPreference='Stop'
        if($env:COMPUTERNAME -ne $cfg.Guest -or (Get-Service KermariaVpnLabAgent).Status -ne 'Stopped'){throw 'Guest/service mismatch'}
        $driver=Get-CimInstance Win32_SystemDriver -Filter "Name='KermariaVpnLab'"
        if($driver.State -ne 'Running' -or (Get-FileHash $driver.PathName -Algorithm SHA256).Hash -ne $cfg.SysHash -or @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count){throw 'Driver/isolation mismatch'}
        $profile='C:\ProgramData\KermariaVPN\MVP-20261104-1615\profiles.json'
        $exe='C:\LAB_ONLY\KVP-AGENT-mvp-20261104-1615\package\Kermaria.Agent.exe'
        if((Get-FileHash $profile -Algorithm SHA256).Hash -ne $cfg.ProfileHash -or (Get-FileHash $exe -Algorithm SHA256).Hash -ne 'BAF5EDF4F8B53D09AFCB58ABAA7A2EDE586E6C53E5B1E7DF822F26118AFC56C0'){throw 'Profile/agent hash mismatch'}
        $item=Get-Item 'HKLM:\SYSTEM\CurrentControlSet\Services\KermariaVpnLabAgent'
        $expectedImage='"'+$exe+'" --service-lab'
        $expectedEnv=[string[]]@('KVPN_LAB_PILOT=LAB_ONLY',"KVPN_LAB_PILOT_PROFILE_FILE=$profile")
        if($item.GetValue('ImagePath',$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) -cne $expectedImage -or (@($item.GetValue('Environment')) -join [char]10) -cne ($expectedEnv -join [char]10)){throw 'SCM configuration mismatch'}
        $started=[DateTime]::UtcNow
        $startError=$null
        try {Start-Service KermariaVpnLabAgent -ErrorAction Stop}catch{$startError=$_.Exception.Message}
        Start-Sleep -Seconds 3
        $service=Get-CimInstance Win32_Service -Filter "Name='KermariaVpnLabAgent'"
        $process=if($service.ProcessId -gt 0){Get-CimInstance Win32_Process -Filter "ProcessId=$($service.ProcessId)"|Select-Object ProcessId,ExecutablePath,CommandLine}else{$null}
        $events=@(Get-WinEvent -FilterHashtable @{LogName='Application';StartTime=$started.AddSeconds(-2)} -ErrorAction SilentlyContinue|Where-Object Message -match 'service_start|service_failure|service_stop'|Select-Object -First 12 TimeCreated,Id,ProviderName,Message)
        [pscustomobject]@{Role=$role;Guest=$env:COMPUTERNAME;Utc=[DateTime]::UtcNow.ToString('o');StartError=$startError;Service=$service|Select-Object Name,State,StartName,ProcessId,PathName;Process=$process;PipePresent=(Test-Path '\\.\pipe\KermariaVpnLabPilotV1');Events=$events;DriverHash=(Get-FileHash $driver.PathName -Algorithm SHA256).Hash;DefaultRouteCount=@(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count}
    }
}
$result|ConvertTo-Json -Depth 7|Set-Content -LiteralPath (Join-Path $PSScriptRoot ("service-start-$Role-mvp.json")) -Encoding utf8
$result|Select-Object Role,Guest,StartError,Service,Process,PipePresent,Events,DriverHash,DefaultRouteCount|ConvertTo-Json -Depth 6
