# LAB_ONLY Windows A. Aucun Connect ni redémarrage après les cycles PnP.
param(
    [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$ExpectedDriverSha256,
    [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$ExpectedAgentSha256,
    [ValidateRange(3,20)][int]$Cycles=5,
    [ValidatePattern('^[a-z0-9-]+$')][string]$Run='native-r01'
)
$ErrorActionPreference='Stop'
if($Cycles -ne 3){throw 'R4_REQUIRES_EXACTLY_3_CYCLES'}
if($env:COMPUTERNAME -ne 'DESKTOP-SU5F9BA' -or !(Test-Path C:\LAB_ONLY\etage3)){throw 'LAB_A_REQUIRED'}
$root="C:\LAB_ONLY\rc1-pnp-20261113\$Run"
if(Test-Path $root){throw 'RESULT_EXISTS'}
New-Item -ItemType Directory -Path $root|Out-Null
$cli='C:\LAB_ONLY\etage3\Kermaria.PilotCli.Lab.exe'
$iperf='C:\LAB_ONLY\iperf3\iperf3.exe'
function Status { (& $cli status|Out-String|ConvertFrom-Json).reply }
function Service {
    $s=Get-CimInstance Win32_Service -Filter "Name='KermariaVpnTunnel'"
    $p=Get-Process -Id $s.ProcessId
    @{pid=$s.ProcessId;path=$s.PathName;startedUtc=$p.StartTime.ToUniversalTime().ToString('o');cpuSeconds=$p.TotalProcessorTime.TotalSeconds}
}
function Pings {
    $p=New-Object Net.NetworkInformation.Ping
    try { @(1..5|ForEach-Object{$v=$p.Send('192.0.2.11',2000);@{status=$v.Status.ToString();rttMs=$v.RoundtripTime}}) }
    finally {$p.Dispose()}
}
function Tcp([string]$Name,[bool]$Reverse,[int]$Seconds) {
    $attempts=@()
    for($attempt=1;$attempt -le 3;$attempt++){
        $label="$Name-attempt$attempt"
        $arguments=@('-c','192.0.2.11','-B','192.0.2.10','-p','5202','-t',"$Seconds",'-J','-w','65536')
        if($Reverse){$arguments+='-R'}
        $process=Start-Process $iperf -ArgumentList $arguments -WindowStyle Hidden -PassThru -RedirectStandardOutput "$root\$label.json" -RedirectStandardError "$root\$label.stderr.txt"
        $timedOut=-not $process.WaitForExit(($Seconds+20)*1000)
        if($timedOut -and -not $process.HasExited -and $process.Path -eq $iperf){
            $process.Kill();$process.WaitForExit()
        }
        $exitCode=$process.ExitCode
        $reply=$null
        try{$reply=Get-Content "$root\$label.json" -Raw -ErrorAction Stop|ConvertFrom-Json -ErrorAction Stop}catch{}
        $bytes=0L
        if($null -ne $reply -and $null -ne $reply.end -and $null -ne $reply.end.sum_received){
            $bytes=[long]$reply.end.sum_received.bytes
        }
        $audit=[ordered]@{attempt=$attempt;timedOut=$timedOut;exitCode=$exitCode;error=$reply.error;bytes=$bytes}
        $attempts+=,$audit
        [IO.File]::WriteAllText("$root\$label-audit.json",($audit|ConvertTo-Json -Depth 4),[Text.UTF8Encoding]::new($false))
        if(-not $timedOut -and ($null -eq $exitCode -or $exitCode -eq 0) -and -not $reply.error -and $bytes -gt 65536){
            return @{name=$Name;reverse=$Reverse;bytes=$bytes;bitsPerSecond=$reply.end.sum_received.bits_per_second;attempts=$attempts}
        }
        if($attempt -lt 3){
            Start-Sleep -Seconds 2
            if((Status).State -ne 'Connected'){throw "TCP_RETRY_DISCONNECTED_$Name"}
        }
    }
    throw "TCP_FAILED_$Name"
}
$r=[ordered]@{scope='LAB_ONLY';startedUtc=[DateTime]::UtcNow.ToString('o');cycles=@();result='FAIL'}
try {
    $r.loaded=(& C:\LAB_ONLY\l2-p0-native-20261112\loaded-probe\LoadedProbe.exe|Out-String|ConvertFrom-Json)
    if(@($r.loaded.correspondances).Count -ne 1 -or $r.loaded.correspondances[0].sha256_fichier_actuel -ne $ExpectedDriverSha256){throw 'LOADED_DRIVER_MISMATCH'}
    $r.verifierBefore=(& verifier /query|Out-String)
    if($r.verifierBefore -notmatch '0x001209bb' -or $r.verifierBefore -notmatch 'KermariaVpn.sys'){throw 'VERIFIER_REQUIRED'}
    $r.serviceBefore=Service
    $exe=($r.serviceBefore.path -split ' --service-lab-tunnel')[0].Trim('"')
    if((Get-FileHash -LiteralPath $exe).Hash -ne $ExpectedAgentSha256){throw 'AGENT_HASH_MISMATCH'}
    $r.initial=Status
    if($r.initial.State -ne 'Connected'){throw 'INITIAL_CONNECTED_REQUIRED'}
    $ids=New-Object 'System.Collections.Generic.HashSet[string]'
    [void]$ids.Add([string]$r.initial.SessionId)
    foreach($n in 1..$Cycles){
        $interruptPort=@{1=5201;2=5203;3=5204}[$n]
        if(!$interruptPort){throw 'INTERRUPTED_PORT_MISSING'}
        $c=[ordered]@{number=$n;startedUtc=[DateTime]::UtcNow.ToString('o');before=Status;samples=@()}
        $r.cycles+=,$c
        if($c.before.State -ne 'Connected'){throw 'CYCLE_CONNECTED_REQUIRED'}
        $c.trafficProbe='iperf3_forceflush_tcp' # Source: output iperf3 pendant session TCP établie
        $traffic=Start-Process $iperf -ArgumentList @('-c','192.0.2.11','-B','192.0.2.10','-p',$interruptPort,'-t','20','-R','-i','1','--forceflush','-f','m','-w','65536') -WindowStyle Hidden -PassThru -RedirectStandardOutput "$root\cycle$n-interrupted.txt" -RedirectStandardError "$root\cycle$n-interrupted.stderr.txt"
        Start-Sleep -Seconds 4
        if($traffic.HasExited){throw 'TRAFFIC_EXITED_BEFORE_PNP'}
        $c.iperfProgress=Get-Content "$root\cycle$n-interrupted.txt" -Raw
        $c.tcpAtPnp=@(Get-NetTCPConnection -RemoteAddress 192.0.2.11 -RemotePort $interruptPort -State Established -ErrorAction SilentlyContinue|Where-Object OwningProcess -eq $traffic.Id|Select LocalAddress,RemoteAddress,LocalPort,RemotePort,State,OwningProcess)
                $units=@{Bytes=1;KBytes=1024;MBytes=1048576;GBytes=1073741824}
        $c.iperfIntervalBytes=0L
        $c.iperfIntervalCount=0
        foreach($match in [regex]::Matches($c.iperfProgress,'(?m)^\[\s*\d+\]\s+[0-9.]+-[0-9.]+\s+sec\s+([0-9.]+)\s+(Bytes|KBytes|MBytes|GBytes)\b')){
            $count=[double]::Parse($match.Groups[1].Value,[Globalization.CultureInfo]::InvariantCulture)
            $unit=$match.Groups[2].Value
            $c.iperfIntervalBytes += [long][Math]::Round($count*$units[$unit])
            $c.iperfIntervalCount++
        }
        if(!$c.tcpAtPnp.Count -or $c.iperfIntervalCount -lt 2 -or $c.iperfIntervalBytes -le 65536){
            throw 'POSITIVE_TCP_TRAFFIC_REQUIRED_BEFORE_PNP'
        }
        try {
            $c.disableRequestedUtc=[DateTime]::UtcNow.ToString('o')
            & pnputil /disable-device 'ROOT\NET\0000' > "$root\cycle$n-disable.txt" 2>&1
            $c.disableExit=$LASTEXITCODE
            $c.disabled=Get-CimInstance Win32_PnPEntity -Filter "DeviceID='ROOT\\NET\\0000'"|Select DeviceID,Status,ConfigManagerErrorCode
            if($c.disableExit -ne 0 -or $c.disabled.ConfigManagerErrorCode -ne 22){throw 'DISABLE_NOT_OBSERVED'}
            Start-Sleep -Seconds 3
            $c.afterDisable=Status
            if($c.afterDisable.State -eq 'Connected'){throw 'FALSE_CONNECTED_WHILE_DISABLED'}
        } finally {
            & pnputil /enable-device 'ROOT\NET\0000' > "$root\cycle$n-enable.txt" 2>&1
            $c.enableExit=$LASTEXITCODE
            if(!$traffic.WaitForExit(1000) -and $traffic.Path -eq $iperf){$traffic.Kill();$traffic.WaitForExit()}
        }
        if($c.enableExit -ne 0){throw 'ENABLE_FAILED'}
        $clock=[Diagnostics.Stopwatch]::StartNew()
        do {
            $s=Status;$c.samples+=@{utc=[DateTime]::UtcNow.ToString('o');state=$s.State;session=$s.SessionId;error=$s.ErrorCode}
            if($s.State -eq 'Quarantine'){throw 'RECOVERY_QUARANTINE'}
            if($s.State -eq 'Connected' -and $s.SessionId -ne $c.before.SessionId){break}
            Start-Sleep -Milliseconds 250
        }while($clock.Elapsed.TotalSeconds -lt 75)
        if($s.State -ne 'Connected' -or !$ids.Add([string]$s.SessionId)){throw 'RECOVERY_NEW_SESSION_REQUIRED'}
        $c.recoveryMs=$clock.Elapsed.TotalMilliseconds;$c.after=$s
        $c.enabled=Get-CimInstance Win32_PnPEntity -Filter "DeviceID='ROOT\\NET\\0000'"|Select DeviceID,Status,ConfigManagerErrorCode
        if($c.enabled.ConfigManagerErrorCode -ne 0){throw 'PNP_NOT_HEALTHY'}
        $clock.Restart()
        do {$ip=Get-NetIPAddress -IPAddress 192.0.2.10 -ErrorAction SilentlyContinue;if($ip.AddressState -eq 'Preferred'){break};Start-Sleep -Milliseconds 200}while($clock.Elapsed.TotalSeconds -lt 20)
        if($ip.AddressState -ne 'Preferred'){throw 'ADDRESS_NOT_READY'}
        $c.pings=Pings
        if(@($c.pings|Where-Object status -ne 'Success').Count){throw 'ICMP_FAILED'}
        Start-Sleep -Seconds 3
        $c.cpuBefore=Service
        # Chaque sens dépasse un renouvellement KVR1 ; la fenêtre finale dure 60 s.
        $c.tcpForward=Tcp "cycle$n-forward" $false 15
        $c.tcpReverse=Tcp "cycle$n-reverse" $true 15
        $c.cpuAfter=Service
        if($c.cpuAfter.pid -ne $r.serviceBefore.pid -or $c.cpuAfter.startedUtc -ne $r.serviceBefore.startedUtc){throw 'SERVICE_RESTARTED'}
        $after=Status
        if($after.State -ne 'Connected' -or $after.SessionId -ne $s.SessionId){throw 'SESSION_CHANGED_DURING_POST_PNP_TRAFFIC'}
        $c.finishedUtc=[DateTime]::UtcNow.ToString('o')
        [IO.File]::WriteAllText("$root\cycle$n-phase.txt",'BEFORE_CHECKPOINT')
        $checkpoint=[ordered]@{
          number=$n;beforeSession=[string]$c.before.SessionId;
          afterSession=[string]$c.after.SessionId;
          recoveredState=[string]$c.after.State;recoveryMs=[double]$c.recoveryMs;
          pingsOk=@($c.pings|Where-Object status -eq 'Success').Count;
          tcpForwardBytes=[long]$c.tcpForward.bytes;
          tcpReverseBytes=[long]$c.tcpReverse.bytes;
          tcpForwardAttempts=@($c.tcpForward.attempts).Count;
          tcpReverseAttempts=@($c.tcpReverse.attempts).Count;
          startedUtc=$c.startedUtc;finishedUtc=$c.finishedUtc
        }
        [IO.File]::WriteAllText("$root\cycle$n-checkpoint.json",
            ($checkpoint|ConvertTo-Json -Depth 3),[Text.UTF8Encoding]::new($false))
        [IO.File]::WriteAllText("$root\cycle$n-phase.txt",'AFTER_CHECKPOINT')
    }
    $r.performanceBefore=Service
    $r.performance=Tcp 'final-60s-downlink' $true 60
    $r.performanceAfter=Service
    $r.result='CANDIDATE_REQUIRES_CORRELATED_PEER_KVR1_AND_VERIFIER_REVIEW'
}catch{$r.error=$_.Exception.Message}
finally{
    [IO.File]::WriteAllText("$root\final-phase.txt",'START_FINALIZER')
    $r.finishedUtc=[DateTime]::UtcNow.ToString('o')
    try {$r.final=Status}catch{$r.finalStatusError=$_.Exception.Message}
    try {$r.serviceAfter=Service}catch{$r.finalServiceError=$_.Exception.Message}
    try {$r.verifierAfter=(& verifier /query|Out-String)}catch{$r.finalVerifierError=$_.Exception.Message}
    $r.eventsDeferred='Collect event logs separately with bounded queries.'
    [IO.File]::WriteAllText("$root\final-phase.txt",'BEFORE_JSON')
    $cycleResults=@()
    foreach($item in $r.cycles){
       $cycleResults+=@{number=$item.number;startedUtc=$item.startedUtc;
          beforeState=$item.before.State;beforeSession=$item.before.SessionId;
          disableExit=$item.disableExit;enableExit=$item.enableExit;
          afterState=$item.after.State;afterSession=$item.after.SessionId;
          recoveryMs=$item.recoveryMs;tcpForward=$item.tcpForward;
          tcpReverse=$item.tcpReverse;pingCount=@($item.pings).Count;
          finishedUtc=$item.finishedUtc;sampleCount=@($item.samples).Count}
    }
    $safe=[ordered]@{scope='LAB_ONLY';run=$Run;
       startedUtc=$r.startedUtc;finishedUtc=$r.finishedUtc;
       result=$r.result;error=$r.error;
       driverSha256=$ExpectedDriverSha256;agentSha256=$ExpectedAgentSha256;
       serviceBefore=$r.serviceBefore;serviceAfter=$r.serviceAfter;
       initialState=$r.initial.State;initialSession=$r.initial.SessionId;
       finalState=$r.final.State;finalSession=$r.final.SessionId;
       finalError=$r.final.ErrorCode;verifierActive=($r.verifierAfter -match '0x001209bb');
       cycles=$cycleResults;performance=$r.performance;eventsDeferred=$r.eventsDeferred}
    $json=$safe|ConvertTo-Json -Depth 8
    [IO.File]::WriteAllText("$root\final-phase.txt",'AFTER_JSON')
    [IO.File]::WriteAllText("$root\result.json",$json,[Text.UTF8Encoding]::new($false));$json
}
