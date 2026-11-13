$ErrorActionPreference = 'Stop'
$root = 'C:\LAB_ONLY\KVP-P10D-C2-20261104-1351'
$cred = Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPP10Server.cred.xml')
$result = Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $cred,$root -ScriptBlock {
    param($cred,$root)
    $vm = Get-VM -Id ([guid]'c31f4734-7a60-4851-8925-a4c70175a0e1')
    if ($vm.Name -ne 'KVP-P10-SERVER' -or $vm.State -ne 'Running') { throw 'Relay VM identity mismatch' }
    $nics = @(Get-VMNetworkAdapter -VM $vm)
    if (@($nics | Where-Object { $_.SwitchId -notin @([guid]'b1d46dbf-e293-474a-a455-07abfa885d3d',[guid]'f0e42b40-096d-4807-aa63-e3dc077f5a96') }).Count) { throw 'Relay has unexpected switch' }
    Invoke-Command -VMId $vm.Id -Credential $cred -ArgumentList $root -ScriptBlock {
        param($root)
        $ErrorActionPreference = 'Stop'
        if ($env:COMPUTERNAME -ne 'WIN-A23GHFAEL9P') { throw 'Relay guest identity mismatch' }
        $expect = @{'Ethernet'='198.18.10.1';'Ethernet 2'='198.18.20.1'}
        foreach ($alias in $expect.Keys) {
            if (@(Get-NetIPAddress -InterfaceAlias $alias -AddressFamily IPv4 | Where-Object IPAddress -eq $expect[$alias]).Count -ne 1) { throw "Relay IP mismatch: $alias" }
            if (@(Get-NetIPInterface -InterfaceAlias $alias | Where-Object { $_.Forwarding.ToString() -ne 'Disabled' }).Count) { throw 'Forwarding enabled' }
        }
        if (@(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count -or @(Get-NetRoute -DestinationPrefix '::/0' -ErrorAction SilentlyContinue).Count) { throw 'Default route present' }
        if (@(Get-NetUDPEndpoint -LocalPort 4433 -ErrorAction SilentlyContinue).Count -or @(Get-NetTCPConnection -LocalPort 18080 -State Listen -ErrorAction SilentlyContinue).Count) { throw 'Listener already present' }
        $names = @('KVP-C2-CRL-A-1351','KVP-C2-CRL-B-1351','KVP-C2-QUIC-A-1351','KVP-C2-QUIC-B-1351')
        if (@($names | Where-Object { Get-NetFirewallRule -Name $_ -ErrorAction SilentlyContinue }).Count) { throw 'Firewall rule already present' }
        if (-not (Get-Acl -LiteralPath $root).AreAccessRulesProtected) { throw 'Campaign ACL unprotected' }
        $bin = Join-Path $root 'bin'
        $private = Join-Path $root 'private'
        $public = Join-Path $root 'public'
        $logs = Join-Path $root 'logs'
        if ((Get-FileHash (Join-Path $bin 'kvp-server-lab.exe') -Algorithm SHA256).Hash -ne '57DB08309A9B89C970C4CC0F9DC699CA29B34051EF4AD0D059D1B7F112A0911B') { throw 'Server hash mismatch' }
        if ((Get-FileHash (Join-Path $bin 'kvp-crl-host-lab.exe') -Algorithm SHA256).Hash -ne 'FCB535F86A23A49B836BE238ED9B383D1AF6A765CB5A2FE7D04AF6864847E4E7') { throw 'CRL host hash mismatch' }
        $crlHash = (Get-FileHash (Join-Path $public 'ca.crl') -Algorithm SHA256).Hash
        if ($crlHash -ne '3DC2C758B1393A2C15B90EA24D75FC746B1CE1A3094FF7DDD3BA5EE9F19D948E') { throw 'CRL hash mismatch' }
        $policy = Get-Content (Join-Path $private 'policy.json') -Raw | ConvertFrom-Json
        if ([DateTimeOffset]::FromUnixTimeSeconds([long]$policy.expires_at) -le [DateTimeOffset]::UtcNow) { throw 'Policy expired' }
        $crlArgs = @('--lab-only','LAB_ONLY','--public-dir',$public,'--sha256',$crlHash,'--provisioning-authorization','KVP-C2-LAB-AUTH-20261104')
        $crl = Start-Process -FilePath (Join-Path $bin 'kvp-crl-host-lab.exe') -ArgumentList $crlArgs -WindowStyle Hidden -RedirectStandardOutput (Join-Path $logs 'crl.stdout.log') -RedirectStandardError (Join-Path $logs 'crl.stderr.log') -PassThru
        Start-Sleep -Seconds 3
        if ($crl.HasExited -or @(Get-NetTCPConnection -LocalPort 18080 -State Listen | Where-Object LocalAddress -in @('198.18.10.1','198.18.20.1')).Count -ne 2) { throw 'CRL host did not bind both addresses' }
        New-NetFirewallRule -Name $names[0] -DisplayName $names[0] -Direction Inbound -Action Allow -Protocol TCP -LocalPort 18080 -LocalAddress '198.18.10.1' -RemoteAddress '198.18.10.3' -InterfaceAlias 'Ethernet' -Profile Any -Program (Join-Path $bin 'kvp-crl-host-lab.exe') | Out-Null
        New-NetFirewallRule -Name $names[1] -DisplayName $names[1] -Direction Inbound -Action Allow -Protocol TCP -LocalPort 18080 -LocalAddress '198.18.20.1' -RemoteAddress '198.18.20.3' -InterfaceAlias 'Ethernet 2' -Profile Any -Program (Join-Path $bin 'kvp-crl-host-lab.exe') | Out-Null
        $env:KVPN_LAB_POLICY_ORGANIZATION = 'lab-org'
        $env:KVPN_LAB_POLICY_STATE = Join-Path $root 'state\policy-journal'
        $env:KVPN_LAB_POLICY_JOURNAL_KEY = Join-Path $private 'journal-key.bin'
        $env:KVPN_LAB_ALLOWED_PEERS = '198.18.10.3,198.18.20.3'
        $env:KVPN_LAB_REQUIRE_CLIENT_CRL = 'LAB_ONLY'
        $env:KVPN_LAB_CLIENT_CRL = Join-Path $private 'ca.crl'
        $serverArgs = @('198.18.10.1:4433',(Join-Path $private 'server-a.der'),(Join-Path $private 'server-a.key.der'),(Join-Path $private 'ca.der'),(Join-Path $private 'policy.json'),(Join-Path $private 'policy.sig'),(Join-Path $private 'public.bin'),'--second-listen','198.18.20.1:4433','--second-server-cert',(Join-Path $private 'server-b.der'),'--second-server-key',(Join-Path $private 'server-b.key.der'))
        $server = Start-Process -FilePath (Join-Path $bin 'kvp-server-lab.exe') -ArgumentList $serverArgs -WindowStyle Hidden -RedirectStandardOutput (Join-Path $logs 'server.stdout.log') -RedirectStandardError (Join-Path $logs 'server.stderr.log') -PassThru
        Start-Sleep -Seconds 3
        if ($server.HasExited -or @(Get-NetUDPEndpoint -LocalPort 4433 | Where-Object LocalAddress -in @('198.18.10.1','198.18.20.1')).Count -ne 2) { throw 'QUIC server did not bind both addresses' }
        New-NetFirewallRule -Name $names[2] -DisplayName $names[2] -Direction Inbound -Action Allow -Protocol UDP -LocalPort 4433 -LocalAddress '198.18.10.1' -RemoteAddress '198.18.10.3' -InterfaceAlias 'Ethernet' -Profile Any -Program (Join-Path $bin 'kvp-server-lab.exe') | Out-Null
        New-NetFirewallRule -Name $names[3] -DisplayName $names[3] -Direction Inbound -Action Allow -Protocol UDP -LocalPort 4433 -LocalAddress '198.18.20.1' -RemoteAddress '198.18.20.3' -InterfaceAlias 'Ethernet 2' -Profile Any -Program (Join-Path $bin 'kvp-server-lab.exe') | Out-Null
        [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');CrLPid=$crl.Id;ServerPid=$server.Id;CrlHash=$crlHash;FirewallRules=$names;SocketsTCP=@(Get-NetTCPConnection -LocalPort 18080 -State Listen | Select-Object LocalAddress,LocalPort,OwningProcess);SocketsUDP=@(Get-NetUDPEndpoint -LocalPort 4433 | Select-Object LocalAddress,LocalPort,OwningProcess);ServerStderr=@(Get-Content (Join-Path $logs 'server.stderr.log') -Tail 8);CrlStdout=@(Get-Content (Join-Path $logs 'crl.stdout.log') -Tail 8)}
    }
}
$result | ConvertTo-Json -Depth 7 | Set-Content -LiteralPath (Join-Path $PSScriptRoot 'relay-start-result.json') -Encoding utf8
$result | Select-Object Utc,CrlPid,ServerPid,CrlHash,FirewallRules,SocketsTCP,SocketsUDP | ConvertTo-Json -Depth 5
