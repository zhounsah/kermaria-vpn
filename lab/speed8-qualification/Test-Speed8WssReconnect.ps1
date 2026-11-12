[CmdletBinding()]
param([Parameter(Mandatory)][ValidateSet('ControllerRestart','Network')][string]$Fault,
      [Parameter(Mandatory)][string]$EvidenceDirectory)
$ErrorActionPreference='Stop'
[IO.Directory]::CreateDirectory([IO.Path]::GetFullPath($EvidenceDirectory))|Out-Null
$bridge=Join-Path $PSScriptRoot 'Invoke-Speed8Guest.ps1'
$clientBefore=& $bridge -Role Client -ScriptBlock {(Get-CimInstance Win32_Service -Filter "Name='KermariaVpnTunnel'").ProcessId}
$begin=[DateTimeOffset]::UtcNow
if($Fault -eq 'Network'){
    $injected=& $bridge -Role Client -ScriptBlock {
        $ErrorActionPreference='Stop';$name='KVP-Speed8-WSS-Outage-20261112'
        if(Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue){throw 'OUTAGE_RULE_EXISTS'}
        try {New-NetFirewallRule -Name $name -DisplayName 'KVP Speed8 temporary WSS outage LAB_ONLY' -Direction Outbound -Action Block -Protocol TCP -RemoteAddress 198.18.10.1 -RemotePort 5089 -Profile Any|Out-Null;Start-Sleep -Seconds 45}
        finally {Remove-NetFirewallRule -Name $name -ErrorAction Stop}
        [pscustomobject]@{removedAt=[DateTimeOffset]::UtcNow.ToString('O');ruleRemaining=[bool](Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue)}
    }
}else{
    $injected=& $bridge -Role Controller -ScriptBlock {
        $ErrorActionPreference='Stop';$before=(Get-CimInstance Win32_Service -Filter "Name='KermariaVpnControlApiLab'").ProcessId
        try {Stop-Service KermariaVpnControlApiLab;Start-Sleep -Seconds 30}finally{Start-Service KermariaVpnControlApiLab}
        [pscustomobject]@{startedAt=[DateTimeOffset]::UtcNow.ToString('O');beforePid=$before;afterPid=(Get-CimInstance Win32_Service -Filter "Name='KermariaVpnControlApiLab'").ProcessId}
    }
}
$injected|ConvertTo-Json -Depth 5|Set-Content (Join-Path $EvidenceDirectory 'fault.json') -Encoding UTF8
$samples=@();$online=$false
for($attempt=0;$attempt -lt 30;$attempt++){
    $sample=& $bridge -Role Controller -ScriptBlock {
        $cfg=Get-Content C:/ProgramData/KermariaVPN/DEV/ControlApi/service.json -Raw|ConvertFrom-Json
        $s=Invoke-RestMethod http://127.0.0.1:5088/api/v1/managed-adapters/KVP-SPEED8-CLI -Headers @{Authorization='Bearer '+$cfg.adminToken} -TimeoutSec 4
        [pscustomobject]@{at=[DateTimeOffset]::UtcNow.ToString('O');online=$s.online;lastObservation=$s.snapshot.lastObservationReceivedAt}
    }
    $samples+=$sample;$online=$sample.online
    if($online){break};Start-Sleep -Seconds 3
}
$after=& $bridge -Role Client -ScriptBlock {
    [pscustomobject]@{pid=(Get-CimInstance Win32_Service -Filter "Name='KermariaVpnTunnel'").ProcessId
    events=@(Get-WinEvent -FilterHashtable @{LogName='Application';ProviderName='Application';StartTime=(Get-Date).AddMinutes(-10)} -MaxEvents 150|ForEach-Object{foreach($p in $_.Properties){try{$j=$p.Value|ConvertFrom-Json;if($j.event_name -eq 'managed_adapter_channel'){$j}}catch{}}})}
}
$after|ConvertTo-Json -Depth 7|Set-Content (Join-Path $EvidenceDirectory 'client.json') -Encoding UTF8
$result=[pscustomobject]@{fault=$Fault;started=$begin.ToString('O');ended=[DateTimeOffset]::UtcNow.ToString('O');clientPidBefore=[int]$clientBefore;clientPidAfter=$after.pid;online=$online;pass=($online -and [int]$clientBefore -eq $after.pid);samples=$samples}
$result|ConvertTo-Json -Depth 6|Set-Content (Join-Path $EvidenceDirectory 'result.json') -Encoding UTF8
$result
if(!$result.pass){throw 'RECONNECTION_NOT_CONFIRMED_WITH_SAME_CLIENT_PROCESS'}
