$ErrorActionPreference='Stop'
$cred=Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPP10Server.cred.xml')
$proof=Get-Content -LiteralPath (Join-Path $PSScriptRoot 'policy-revision2-public-proof.json') -Raw|ConvertFrom-Json
$result=Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $cred,$proof -ScriptBlock {
    param($cred,$proof)
    $vm=Get-VM -Id ([guid]'c31f4734-7a60-4851-8925-a4c70175a0e1')
    $nics=@(Get-VMNetworkAdapter -VM $vm)
    if($vm.Name -ne 'KVP-P10-SERVER' -or $vm.State -ne 'Running' -or $nics.Count -ne 2 -or
        ([guid]'b1d46dbf-e293-474a-a455-07abfa885d3d' -notin @($nics.SwitchId)) -or
        ([guid]'f0e42b40-096d-4807-aa63-e3dc077f5a96' -notin @($nics.SwitchId))){throw 'Relay VM/switch mismatch'}
    Invoke-Command -VMId $vm.Id -Credential $cred -ArgumentList $proof -ScriptBlock {
        param($proof)
        $ErrorActionPreference='Stop'
        if($env:COMPUTERNAME -ne 'WIN-A23GHFAEL9P'){throw 'Relay guest mismatch'}
        $root='C:\LAB_ONLY\KVP-MVP-20261104-1615'
        $bin=Join-Path $root 'bin';$private=Join-Path $root 'private';$public=Join-Path $root 'public';$logs=Join-Path $root 'logs'
        $serverExe=Join-Path $bin 'kvp-server-lab.exe';$crlExe=Join-Path $bin 'kvp-crl-host-lab.exe'
        $policyPath=Join-Path $private 'policy-rev-2.json';$sigPath=Join-Path $private 'policy-rev-2.sig'
        $names=@('KVP-MVP-CRL-A-1615','KVP-MVP-CRL-B-1615','KVP-MVP-QUIC-A-1615','KVP-MVP-QUIC-B-1615')
        if(-not (Get-Acl $root).AreAccessRulesProtected -or
            (Get-FileHash $serverExe -Algorithm SHA256).Hash -cne '57DB08309A9B89C970C4CC0F9DC699CA29B34051EF4AD0D059D1B7F112A0911B' -or
            (Get-FileHash $crlExe -Algorithm SHA256).Hash -cne 'FCB535F86A23A49B836BE238ED9B383D1AF6A765CB5A2FE7D04AF6864847E4E7' -or
            (Get-FileHash (Join-Path $public 'ca.crl') -Algorithm SHA256).Hash -cne '73B7D7AF87EC9B3953462A6E60555AA472A6CA6D260D83BC3941BBF00F43CE3D' -or
            (Get-FileHash $policyPath -Algorithm SHA256).Hash -cne $proof.policy_sha256 -or
            (Get-FileHash $sigPath -Algorithm SHA256).Hash -cne $proof.signature_sha256){throw 'Relay package hash mismatch'}
        $policy=Get-Content $policyPath -Raw|ConvertFrom-Json
        $expiry=[DateTimeOffset]::FromUnixTimeSeconds([long]$policy.expires_at)
        if($policy.revision -ne 2 -or $expiry -le [DateTimeOffset]::UtcNow.AddMinutes(10)){throw 'Relay policy invalid or near expiry'}
        foreach($pair in @(@('Ethernet','198.18.10.1'),@('Ethernet 2','198.18.20.1'))){
            if(@(Get-NetIPAddress -InterfaceAlias $pair[0] -AddressFamily IPv4|Where-Object IPAddress -eq $pair[1]).Count -ne 1 -or
                @(Get-NetIPInterface -InterfaceAlias $pair[0]|Where-Object Forwarding -ne 'Disabled').Count){throw 'Relay IP/forwarding mismatch'}
        }
        if(@(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count -or
            @(Get-NetUDPEndpoint -LocalPort 4433 -ErrorAction SilentlyContinue).Count -or
            @(Get-NetTCPConnection -LocalPort 18080 -State Listen -ErrorAction SilentlyContinue).Count){throw 'Relay route/listener mismatch'}
        $rules=@(foreach($name in $names){Get-NetFirewallRule -Name $name -ErrorAction Stop})
        if($rules.Count -ne 4 -or @($rules|Where-Object {$_.Enabled -ne 'False' -or $_.Direction -ne 'Inbound' -or $_.Action -ne 'Allow'}).Count){throw 'Relay rules mismatch'}
        $journal=Join-Path $root 'state\policy-journal'
        $journalBefore=(Get-FileHash $journal -Algorithm SHA256).Hash
        $crl=$null;$server=$null;$success=$false
        try {
            $crlArgs=@('--lab-only','LAB_ONLY','--public-dir',$public,'--sha256','73B7D7AF87EC9B3953462A6E60555AA472A6CA6D260D83BC3941BBF00F43CE3D','--provisioning-authorization','KVP-MVP-LAB-AUTH-20261104')
            $crl=Start-Process -FilePath $crlExe -ArgumentList $crlArgs -WindowStyle Hidden -RedirectStandardOutput (Join-Path $logs 'crl-rev2.stdout.log') -RedirectStandardError (Join-Path $logs 'crl-rev2.stderr.log') -PassThru
            Start-Sleep -Seconds 2
            if($crl.HasExited -or @(Get-NetTCPConnection -LocalPort 18080 -State Listen|Where-Object LocalAddress -in @('198.18.10.1','198.18.20.1')).Count -ne 2){throw 'CRL host failed'}
            $env:KVPN_LAB_POLICY_ORGANIZATION='lab-org'
            $env:KVPN_LAB_POLICY_STATE=$journal
            $env:KVPN_LAB_POLICY_JOURNAL_KEY=Join-Path $private 'journal-key.bin'
            $env:KVPN_LAB_ALLOWED_PEERS='198.18.10.3,198.18.20.3'
            $env:KVPN_LAB_REQUIRE_CLIENT_CRL='LAB_ONLY'
            $env:KVPN_LAB_CLIENT_CRL=Join-Path $private 'ca.crl'
            $serverArgs=@('198.18.10.1:4433',(Join-Path $private 'server-a.der'),(Join-Path $private 'server-a.key.der'),(Join-Path $private 'ca.der'),$policyPath,$sigPath,(Join-Path $private 'public.bin'),'--second-listen','198.18.20.1:4433','--second-server-cert',(Join-Path $private 'server-b.der'),'--second-server-key',(Join-Path $private 'server-b.key.der'))
            $server=Start-Process -FilePath $serverExe -ArgumentList $serverArgs -WindowStyle Hidden -RedirectStandardOutput (Join-Path $logs 'server-rev2.stdout.log') -RedirectStandardError (Join-Path $logs 'server-rev2.stderr.log') -PassThru
            Start-Sleep -Seconds 2
            if($server.HasExited -or @(Get-NetUDPEndpoint -LocalPort 4433|Where-Object LocalAddress -in @('198.18.10.1','198.18.20.1')).Count -ne 2){throw 'QUIC server failed'}
            foreach($name in $names){Enable-NetFirewallRule -Name $name -ErrorAction Stop}
            $success=$true
            [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');Guest=$env:COMPUTERNAME;PolicyRevision=2;PolicyExpiresUtc=$expiry.ToString('o');PolicyHash=$proof.policy_sha256;JournalBefore=$journalBefore;JournalHeldByServer=$true;CrlPid=$crl.Id;ServerPid=$server.Id;CrlSockets=@(Get-NetTCPConnection -LocalPort 18080 -State Listen|Select-Object LocalAddress,LocalPort,OwningProcess);QuicSockets=@(Get-NetUDPEndpoint -LocalPort 4433|Select-Object LocalAddress,LocalPort,OwningProcess);Rules=@(foreach($name in $names){Get-NetFirewallRule -Name $name|Select-Object Name,Enabled,Direction,Action});DefaultRoutes=@(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue)}
        }finally{
            if(-not $success){foreach($name in $names){Disable-NetFirewallRule -Name $name -ErrorAction SilentlyContinue};foreach($p in @($server,$crl)){if($null -ne $p -and -not $p.HasExited){Stop-Process -Id $p.Id -ErrorAction SilentlyContinue}}}
        }
    }
}
$result|ConvertTo-Json -Depth 7|Set-Content -LiteralPath (Join-Path $PSScriptRoot 'relay-revision2-start.json') -Encoding utf8
$result|Select-Object Utc,PolicyRevision,PolicyExpiresUtc,CrlPid,ServerPid,CrlSockets,QuicSockets,DefaultRoutes|ConvertTo-Json -Depth 6
