$ErrorActionPreference='Stop'
$cred=Import-Clixml (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPP10Server.cred.xml')
$result=Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $cred -ScriptBlock {
    param($cred)
    $vm=Get-VM -Id ([guid]'c31f4734-7a60-4851-8925-a4c70175a0e1')
    if($vm.Name -ne 'KVP-P10-SERVER' -or $vm.State -ne 'Running'){throw 'Relay VM mismatch'}
    $nics=@(Get-VMNetworkAdapter -VM $vm)
    if($nics.Count -ne 2 -or ([guid]'b1d46dbf-e293-474a-a455-07abfa885d3d' -notin @($nics.SwitchId)) -or ([guid]'f0e42b40-096d-4807-aa63-e3dc077f5a96' -notin @($nics.SwitchId))){throw 'Relay private switch mismatch'}
    Invoke-Command -VMId $vm.Id -Credential $cred -ScriptBlock {
        $ErrorActionPreference='Stop'
        if($env:COMPUTERNAME -ne 'WIN-A23GHFAEL9P'){throw 'Relay guest mismatch'}
        $expected=@{
            4364='C:\LAB_ONLY\KVP-P10D-C2-20261104-1351\bin\kvp-crl-host-lab.exe'
            4768='C:\LAB_ONLY\KVP-P10D-C2-20261104-1351\bin\kvp-server-lab.exe'
        }
        $processes=@(Get-CimInstance Win32_Process|Where-Object ProcessId -in @(4364,4768)|Select-Object ProcessId,ExecutablePath)
        if($processes.Count -ne 2){throw 'Relay process count mismatch'}
        foreach($p in $processes){if($p.ExecutablePath -ne $expected[[int]$p.ProcessId]){throw 'Relay process path mismatch'}}
        $udp=@(Get-NetUDPEndpoint -LocalPort 4433|Select-Object LocalAddress,LocalPort,OwningProcess)
        $tcp=@(Get-NetTCPConnection -LocalPort 18080 -State Listen|Select-Object LocalAddress,LocalPort,OwningProcess)
        if($udp.Count -ne 2 -or $tcp.Count -ne 2 -or @($udp|Where-Object OwningProcess -ne 4768).Count -ne 0 -or @($tcp|Where-Object OwningProcess -ne 4364).Count -ne 0){throw 'Relay socket mismatch'}
        $names=@('KVP-C2-CRL-A-1351','KVP-C2-CRL-B-1351','KVP-C2-QUIC-A-1351','KVP-C2-QUIC-B-1351')
        $rules=@(foreach($name in $names){Get-NetFirewallRule -Name $name -ErrorAction Stop|Select-Object Name,Enabled,Direction,Action})
        if($rules.Count -ne 4 -or @($rules|Where-Object { $_.Direction -ne 'Inbound' -or $_.Action -ne 'Allow' }).Count -ne 0){throw 'Relay firewall rule mismatch'}
        foreach($pidNumber in @(4768,4364)){Stop-Process -Id $pidNumber -ErrorAction Stop}
        foreach($name in $names){Disable-NetFirewallRule -Name $name -ErrorAction Stop}
        Start-Sleep -Seconds 2
        [pscustomobject]@{
            Utc=[DateTime]::UtcNow.ToString('o');Guest=$env:COMPUTERNAME;ProcessesBefore=$processes;UDPBefore=$udp;TCPBefore=$tcp;RulesBefore=$rules
            ProcessesAfter=@(Get-CimInstance Win32_Process|Where-Object ProcessId -in @(4364,4768)|Select-Object ProcessId,ExecutablePath)
            UDPAfter=@(Get-NetUDPEndpoint -LocalPort 4433 -ErrorAction SilentlyContinue|Select-Object LocalAddress,LocalPort,OwningProcess)
            TCPAfter=@(Get-NetTCPConnection -LocalPort 18080 -State Listen -ErrorAction SilentlyContinue|Select-Object LocalAddress,LocalPort,OwningProcess)
            RulesAfter=@(foreach($name in $names){Get-NetFirewallRule -Name $name|Select-Object Name,Enabled,Direction,Action})
        }
    }
}
$result|ConvertTo-Json -Depth 8|Set-Content -LiteralPath (Join-Path $PSScriptRoot 'relay-stop-after-trial.json') -Encoding utf8
$result|Select-Object Utc,ProcessesBefore,ProcessesAfter,UDPAfter,TCPAfter,RulesAfter|ConvertTo-Json -Depth 6
