param(
    [Parameter(Mandatory=$true)][ValidateSet('QUAL','C2')][string]$Role,
    [Parameter(Mandatory=$true)][ValidateSet('list','status','connect','disconnect')][string]$Operation,
    [string]$ProfileId,
    [string]$SessionId,
    [string]$RunTag='first'
)
$ErrorActionPreference='Stop'
if($RunTag -notmatch '^[A-Za-z0-9_-]{1,32}$'){throw 'Invalid run tag'}
if($Operation -in @('connect','disconnect') -and $ProfileId -notmatch '^[A-Za-z0-9_-]{1,64}$'){throw 'Invalid profile ID'}
if($Operation -eq 'disconnect' -and -not [guid]::TryParse($SessionId,[ref]([guid]::Empty))){throw 'Invalid session ID'}
$cfg=if($Role -eq 'QUAL'){
    [pscustomobject]@{VmId=[guid]'40900de7-8bf6-434e-8575-e626c52ecd14';VmName='KVP-P10-NDIS-QUAL-01';Guest='KVP-P10-NDISQ1';Cred='KVPNDISQual.cred.xml';Switch=[guid]'b1d46dbf-e293-474a-a455-07abfa885d3d';User='KVP-P10-NDISQ1\Administrateur';Sid='S-1-5-21-970465483-1468859008-545827334-500'}
}else{
    [pscustomobject]@{VmId=[guid]'69cc8775-23ae-4651-90e7-1804cf8ad68b';VmName='KVP-P10D-C2-DISPOSABLE-20261104';Guest='KVP-P10D-C2';Cred='KVPC2Disposable.cred.xml';Switch=[guid]'f0e42b40-096d-4807-aa63-e3dc077f5a96';User='KVP-P10D-C2\defaultuser0';Sid='S-1-5-21-67227021-2980848525-1770505443-1001'}
}
$cred=Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA ('KermariaVPN\'+$cfg.Cred))
$result=Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $cred,$cfg,$Role,$Operation,$ProfileId,$SessionId,$RunTag -ScriptBlock {
    param($cred,$cfg,$role,$operation,$profileId,$sessionId,$runTag)
    $vm=Get-VM -Id $cfg.VmId
    if($vm.Name -ne $cfg.VmName -or $vm.State -ne 'Running' -or @((Get-VMNetworkAdapter -VM $vm)|Where-Object SwitchId -eq $cfg.Switch).Count -ne 1){throw 'VM/switch mismatch'}
    Invoke-Command -VMId $vm.Id -Credential $cred -ArgumentList $cfg,$role,$operation,$profileId,$sessionId,$runTag -ScriptBlock {
        param($cfg,$role,$operation,$profileId,$sessionId,$runTag)
        $ErrorActionPreference='Stop'
        if($env:COMPUTERNAME -ne $cfg.Guest -or (Get-Service KermariaVpnLabAgent).Status -ne 'Running'){throw 'Guest/service mismatch'}
        $console=(Get-CimInstance Win32_ComputerSystem).UserName
        if($console -cne $cfg.User){throw "Console user mismatch: $console"}
        $profileReg="HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$($cfg.Sid)"
        $userPath=[Environment]::ExpandEnvironmentVariables((Get-ItemProperty $profileReg).ProfileImagePath)
        $exe='C:\LAB_ONLY\KVP-PILOTCLI-mvp-20261104-1615\package\Kermaria.PilotCli.Lab.exe'
        if((Get-FileHash $exe -Algorithm SHA256).Hash -ne '7CA64BF88AE2E5CD18AE638734793B9B757E29A2EC1A0FDD9FA383C914312712'){throw 'CLI hash mismatch'}
        $taskName="KVP-MVP-$role-$operation-$runTag-1615"
        if(Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue){throw 'Task already exists'}
        $arg=$operation
        if($operation -in @('connect','disconnect')){$arg+=" $profileId"}
        if($operation -eq 'disconnect'){$arg+=" $sessionId"}
        $action=New-ScheduledTaskAction -Execute $exe -Argument $arg
        $principal=New-ScheduledTaskPrincipal -UserId $cfg.User -LogonType Interactive -RunLevel Limited
        $settings=New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
        $before=[DateTime]::UtcNow
        Register-ScheduledTask -TaskName $taskName -Action $action -Principal $principal -Settings $settings -Description 'Kermaria VPN LAB_ONLY IPC interactive witness'|Out-Null
        Start-ScheduledTask -TaskName $taskName
        $task=$null
        for($i=0;$i -lt 20;$i++){
            Start-Sleep -Seconds 1
            $task=Get-ScheduledTask -TaskName $taskName
            $info=Get-ScheduledTaskInfo -TaskName $taskName
            if($task.State -ne 'Running' -and $info.LastRunTime -ge $before.AddSeconds(-5)){break}
        }
        $file=Join-Path $userPath "AppData\Local\KermariaVPN\MVP-20261104-1615\pilot-$operation.json"
        $witness=if(Test-Path $file){Get-Content $file -Raw|ConvertFrom-Json}else{$null}
        [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');Role=$role;Guest=$env:COMPUTERNAME;Console=$console;TaskName=$taskName;TaskState=$task.State.ToString();LastRunTime=$info.LastRunTime;LastTaskResult=$info.LastTaskResult;WitnessPath=$file;Witness=$witness;ServiceState=(Get-Service KermariaVpnLabAgent).Status.ToString()}
    }
}
$result|ConvertTo-Json -Depth 9|Set-Content -LiteralPath (Join-Path $PSScriptRoot "interactive-$Role-$Operation-$RunTag.json") -Encoding utf8
$result|Select-Object Role,Guest,Console,TaskName,TaskState,LastRunTime,LastTaskResult,Witness,ServiceState|ConvertTo-Json -Depth 8
