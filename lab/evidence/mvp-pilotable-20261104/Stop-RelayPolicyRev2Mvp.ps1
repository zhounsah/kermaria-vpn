$ErrorActionPreference='Stop'
$started=Get-Content -LiteralPath (Join-Path $PSScriptRoot 'relay-revision2-active.json') -Raw|ConvertFrom-Json -AsHashtable
$cred=Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPP10Server.cred.xml')
$result=Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $cred,$started -ScriptBlock {
    param($cred,$started)
    $vm=Get-VM -Id ([guid]'c31f4734-7a60-4851-8925-a4c70175a0e1')
    $nics=@(Get-VMNetworkAdapter -VM $vm)
    if($vm.Name -ne 'KVP-P10-SERVER' -or $vm.State -ne 'Running' -or $nics.Count -ne 2 -or ([guid]'b1d46dbf-e293-474a-a455-07abfa885d3d' -notin @($nics.SwitchId)) -or ([guid]'f0e42b40-096d-4807-aa63-e3dc077f5a96' -notin @($nics.SwitchId))){throw 'Relay VM/isolation mismatch'}
    Invoke-Command -VMId $vm.Id -Credential $cred -ArgumentList $started -ScriptBlock {
        param($started)
        $ErrorActionPreference='Stop'
        if($env:COMPUTERNAME -ne 'WIN-A23GHFAEL9P'){throw 'Relay guest mismatch'}
        $root='C:\LAB_ONLY\KVP-MVP-20261104-1615'
        $expected=@{}
        $expected[[int]$started.CrlPid]=Join-Path $root 'bin\kvp-crl-host-lab.exe'
        $expected[[int]$started.ServerPid]=Join-Path $root 'bin\kvp-server-lab.exe'
        $processes=@(Get-CimInstance Win32_Process|Where-Object ProcessId -in @([int]$started.CrlPid,[int]$started.ServerPid)|Select-Object ProcessId,ExecutablePath,CommandLine)
        if($processes.Count -ne 2){throw 'Relay process count mismatch'}
        foreach($p in $processes){if($p.ExecutablePath -cne $expected[[int]$p.ProcessId]){throw 'Relay process path mismatch'}}
        $server=@($processes|Where-Object ProcessId -eq ([int]$started.ServerPid))[0]
        if(-not $server.CommandLine.Contains('policy-rev-2.json') -or -not $server.CommandLine.Contains('policy-rev-2.sig')){throw 'Relay policy mismatch'}
        $events=@(Get-Content -LiteralPath (Join-Path $root 'logs\server-rev2.stderr.log')|ConvertFrom-Json)
        if(@($events|Where-Object event -eq 'session_open').Count -ne @($events|Where-Object event -eq 'session_closed').Count){throw 'Relay sessions remain open'}
        $udp=@(Get-NetUDPEndpoint -LocalPort 4433|Select-Object LocalAddress,LocalPort,OwningProcess)
        $tcp=@(Get-NetTCPConnection -LocalPort 18080 -State Listen|Select-Object LocalAddress,LocalPort,OwningProcess)
        if($udp.Count -ne 2 -or $tcp.Count -ne 2 -or @($udp|Where-Object OwningProcess -ne ([int]$started.ServerPid)).Count -ne 0 -or @($tcp|Where-Object OwningProcess -ne ([int]$started.CrlPid)).Count -ne 0){throw 'Relay socket mismatch'}
        $names=@('KVP-MVP-CRL-A-1615','KVP-MVP-CRL-B-1615','KVP-MVP-QUIC-A-1615','KVP-MVP-QUIC-B-1615')
        $rules=@(foreach($name in $names){Get-NetFirewallRule -Name $name -ErrorAction Stop|Select-Object Name,Enabled,Direction,Action})
        if($rules.Count -ne 4 -or @($rules|Where-Object {$_.Enabled -ne 'True' -or $_.Direction -ne 'Inbound' -or $_.Action -ne 'Allow'}).Count){throw 'Relay rule mismatch'}
        if(@(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count){throw 'Default route present'}
        foreach($pidNumber in @([int]$started.ServerPid,[int]$started.CrlPid)){Stop-Process -Id $pidNumber -ErrorAction Stop}
        foreach($name in $names){Disable-NetFirewallRule -Name $name -ErrorAction Stop}
        Start-Sleep -Seconds 2
        [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');Guest=$env:COMPUTERNAME;ProcessesBefore=$processes;UDPBefore=$udp;TCPBefore=$tcp;RulesBefore=$rules;SessionOpenCount=@($events|Where-Object event -eq 'session_open').Count;SessionClosedCount=@($events|Where-Object event -eq 'session_closed').Count;ProcessesAfter=@(Get-CimInstance Win32_Process|Where-Object ProcessId -in @([int]$started.ServerPid,[int]$started.CrlPid)|Select-Object ProcessId,ExecutablePath);UDPAfter=@(Get-NetUDPEndpoint -LocalPort 4433 -ErrorAction SilentlyContinue|Select-Object LocalAddress,LocalPort,OwningProcess);TCPAfter=@(Get-NetTCPConnection -LocalPort 18080 -State Listen -ErrorAction SilentlyContinue|Select-Object LocalAddress,LocalPort,OwningProcess);RulesAfter=@(foreach($name in $names){Get-NetFirewallRule -Name $name|Select-Object Name,Enabled,Direction,Action});DefaultRoutes=@(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue);ServerStderrHash=(Get-FileHash -LiteralPath (Join-Path $root 'logs\server-rev2.stderr.log') -Algorithm SHA256).Hash}
    }
}
$result|ConvertTo-Json -Depth 8|Set-Content -LiteralPath (Join-Path $PSScriptRoot 'relay-revision2-stop.json') -Encoding utf8
$result|Select-Object Utc,Guest,ProcessesBefore,ProcessesAfter,UDPAfter,TCPAfter,RulesAfter,DefaultRoutes|ConvertTo-Json -Depth 6
