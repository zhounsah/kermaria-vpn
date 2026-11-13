param(
    [Parameter(Mandatory)][ValidateSet('Client','Peer')][string]$Role,
    [Parameter(Mandatory)][ValidateSet('Connect','Disconnect','Status','ListProfiles')][string]$Operation,
    [Parameter(Mandatory)][string]$OutputFile,
    [string]$RunDirectory='C:\Users\zhounsah\AppData\Local\KermariaVPN\BuildRuns\rc2-integration-20261107\mission-v2-13'
)
$ErrorActionPreference='Stop'
$vm=Get-Content (Join-Path $RunDirectory ('evidence\vm-created-'+$Role+'.json')) -Raw|ConvertFrom-Json
$credential=Import-Clixml (Join-Path $RunDirectory ('private\'+$Role+'.cred.xml'))
$profile=if($Role -eq 'Client'){'v213-c1'}else{'v213-c2'}
$result=Invoke-Command -ComputerName KERMARIA-SRV-01.home.bzh -ArgumentList $credential,$vm,$Operation,$profile -ScriptBlock {
    param($cred,$vm,$operation,$profile)
    $target=Get-VM -Id $vm.id
    if($target.Name -ne $vm.name -or $target.Name -notlike 'KVP-V213-*-CLEAN-20261108'){throw 'VM hors de la campagne.'}
    Invoke-Command -VMId $target.Id -Credential $cred -ArgumentList $vm.computer,$operation,$profile -ScriptBlock {
        param($computer,$operation,$profile)
        $ErrorActionPreference='Stop'
        if($env:COMPUTERNAME -ne $computer){throw 'Machine Windows différente.'}
        $probe='C:\KermariaVPN-Staging\V213\control-probe\Kermaria.L3Active.ControlProbe.exe'
        if((Get-FileHash -LiteralPath $probe).Hash -ne 'E2E56CB8F4DAA05C0E33553DAF46684F995ECA0E99743A87CD8BAFB816AC5378'){throw 'Sonde de contrôle non conforme.'}
        $taskName='Kermaria-V213-LocalControl'
        $arguments=if($operation -eq 'Connect'){"Connect $profile"}else{$operation}
        $action=New-ScheduledTaskAction -Execute $probe -Argument $arguments
        $task=Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
        if($task) {
            if($task.Actions.Count -ne 1 -or $task.Actions[0].Execute -ne $probe -or $task.Principal.LogonType -ne 'ServiceAccount'){throw 'Tâche de contrôle différente.'}
            Set-ScheduledTask -TaskName $taskName -Action $action|Out-Null
        }else{
            $principal=New-ScheduledTaskPrincipal -UserId SYSTEM -LogonType ServiceAccount -RunLevel Highest
            Register-ScheduledTask -TaskName $taskName -Action $action -Principal $principal -Settings (New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Seconds 30))|Out-Null
        }
        $started=[DateTimeOffset]::UtcNow
        Start-ScheduledTask -TaskName $taskName
        $output='C:\ProgramData\KermariaVpnL3Active\control-probe-result.json'
        $reply=$null
        for($i=0;$i -lt 16;$i++) {
            Start-Sleep -Milliseconds 500
            if(Test-Path $output){$candidate=Get-Content -LiteralPath $output -Raw|ConvertFrom-Json;if([DateTimeOffset]::Parse($candidate.utc) -ge $started -and $candidate.operation -ceq $operation){$reply=$candidate;break}}
        }
        if($null -eq $reply){throw 'Aucune réponse de contrôle fraîche.'}
        [pscustomobject]@{utc=[DateTimeOffset]::UtcNow.ToString('o');computer=$env:COMPUTERNAME;control=$reply;taskResult=(Get-ScheduledTaskInfo -TaskName $taskName).LastTaskResult}
    }
}
$result|ConvertTo-Json -Depth 8|Set-Content -LiteralPath $OutputFile -Encoding utf8
$result|ConvertTo-Json -Depth 8
