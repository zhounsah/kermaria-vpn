$ErrorActionPreference='Stop'
$cred=Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPP10Server.cred.xml')
$proof=Get-Content -LiteralPath (Join-Path $PSScriptRoot 'policy-revision2-public-proof.json') -Raw|ConvertFrom-Json
$result=Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $cred,$proof -ScriptBlock {
    param($cred,$proof)
    $vm=Get-VM -Id ([guid]'c31f4734-7a60-4851-8925-a4c70175a0e1')
    $switches=@(Get-VMNetworkAdapter -VM $vm|ForEach-Object {$_.SwitchId.ToString()})
    if($vm.Name -ne 'KVP-P10-SERVER' -or $vm.State -ne 'Running' -or $switches.Count -ne 2 -or
        'b1d46dbf-e293-474a-a455-07abfa885d3d' -notin $switches -or
        'f0e42b40-096d-4807-aa63-e3dc077f5a96' -notin $switches){throw 'Relay VM mismatch'}
    Invoke-Command -VMId $vm.Id -Credential $cred -ArgumentList $proof -ScriptBlock {
        param($proof)
        $root='C:\LAB_ONLY\KVP-MVP-20261104-1615'
        $private=Join-Path $root 'private'
        $policy=Join-Path $private 'policy-rev-2.json'
        $sig=Join-Path $private 'policy-rev-2.sig'
        $serverExe=Join-Path $root 'bin\kvp-server-lab.exe'
        $crlExe=Join-Path $root 'bin\kvp-crl-host-lab.exe'
        $processes=@(Get-CimInstance Win32_Process|Where-Object ExecutablePath -in @($serverExe,$crlExe)|Select-Object ProcessId,ExecutablePath,CommandLine)
        $server=@($processes|Where-Object ExecutablePath -eq $serverExe)
        $crl=@($processes|Where-Object ExecutablePath -eq $crlExe)
        $udp=@(Get-NetUDPEndpoint -LocalPort 4433|Select-Object LocalAddress,LocalPort,OwningProcess)
        $tcp=@(Get-NetTCPConnection -LocalPort 18080 -State Listen|Select-Object LocalAddress,LocalPort,OwningProcess)
        $names=@('KVP-MVP-CRL-A-1615','KVP-MVP-CRL-B-1615','KVP-MVP-QUIC-A-1615','KVP-MVP-QUIC-B-1615')
        $rules=@(foreach($name in $names){Get-NetFirewallRule -Name $name|Select-Object Name,Enabled,Direction,Action})
        $doc=Get-Content $policy -Raw|ConvertFrom-Json
        $routes=@(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue)
        $valid=($env:COMPUTERNAME -eq 'WIN-A23GHFAEL9P' -and $server.Count -eq 1 -and $crl.Count -eq 1 -and
            $server[0].CommandLine.Contains('policy-rev-2.json') -and $server[0].CommandLine.Contains('policy-rev-2.sig') -and
            $udp.Count -eq 2 -and @($udp|Where-Object OwningProcess -ne $server[0].ProcessId).Count -eq 0 -and
            $tcp.Count -eq 2 -and @($tcp|Where-Object OwningProcess -ne $crl[0].ProcessId).Count -eq 0 -and
            $rules.Count -eq 4 -and @($rules|Where-Object Enabled -ne 'True').Count -eq 0 -and
            $routes.Count -eq 0 -and $doc.revision -eq 2 -and
            (Get-FileHash $policy -Algorithm SHA256).Hash -ceq $proof.policy_sha256 -and
            (Get-FileHash $sig -Algorithm SHA256).Hash -ceq $proof.signature_sha256)
        [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');Guest=$env:COMPUTERNAME;Valid=$valid;PolicyRevision=$doc.revision;PolicyExpiresUtc=[DateTimeOffset]::FromUnixTimeSeconds([long]$doc.expires_at).ToString('o');ServerPid=$server[0].ProcessId;CrlPid=$crl[0].ProcessId;Processes=$processes;UdpSockets=$udp;TcpSockets=$tcp;Rules=$rules;DefaultRoutes=$routes;PolicyHash=$proof.policy_sha256;SignatureHash=$proof.signature_sha256}
    }
}
$result|ConvertTo-Json -Depth 7|Set-Content -LiteralPath (Join-Path $PSScriptRoot 'relay-revision2-active.json') -Encoding utf8
$result|Select-Object Utc,Guest,Valid,PolicyRevision,PolicyExpiresUtc,ServerPid,CrlPid,UdpSockets,TcpSockets,DefaultRoutes|ConvertTo-Json -Depth 5
if(-not $result.Valid){exit 2}
