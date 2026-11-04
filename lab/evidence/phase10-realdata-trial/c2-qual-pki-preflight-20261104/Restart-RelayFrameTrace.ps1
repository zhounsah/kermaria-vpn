$ErrorActionPreference='Stop'
$cred=Import-Clixml (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPP10Server.cred.xml')
$result=Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $cred -ScriptBlock {
    param($cred)
    $vm=Get-VM -Id ([guid]'c31f4734-7a60-4851-8925-a4c70175a0e1')
    if($vm.Name -ne 'KVP-P10-SERVER' -or $vm.State -ne 'Running'){throw 'Relay VM mismatch'}
    Invoke-Command -VMId $vm.Id -Credential $cred -ScriptBlock {
        $ErrorActionPreference='Stop'
        if($env:COMPUTERNAME -ne 'WIN-A23GHFAEL9P'){throw 'Relay guest mismatch'}
        $root='C:\LAB_ONLY\KVP-P10D-C2-20261104-1351'
        $bin=Join-Path $root 'bin\kvp-server-lab.exe'
        $private=Join-Path $root 'private'
        $logs=Join-Path $root 'logs'
        if((Get-FileHash $bin -Algorithm SHA256).Hash -ne '57DB08309A9B89C970C4CC0F9DC699CA29B34051EF4AD0D059D1B7F112A0911B'){throw 'Server hash mismatch'}
        $old=Get-CimInstance Win32_Process -Filter 'ProcessId=5928'
        if($old.ExecutablePath -ne $bin){throw 'Old server process mismatch'}
        if(@(Get-NetTCPConnection -LocalPort 18080 -State Listen | Where-Object OwningProcess -eq 4364).Count -ne 2){throw 'CRL host not ready'}
        $policy=Get-Content (Join-Path $private 'policy.json') -Raw|ConvertFrom-Json
        if([DateTimeOffset]::FromUnixTimeSeconds([long]$policy.expires_at) -le [DateTimeOffset]::UtcNow.AddMinutes(5)){throw 'Policy near expiry'}
        $stdout=Join-Path $logs 'server-trial3.stdout.log'
        $stderr=Join-Path $logs 'server-trial3.stderr.log'
        if((Test-Path $stdout) -or (Test-Path $stderr)){throw 'Trial3 logs already exist'}
        Stop-Process -Id 5928 -ErrorAction Stop
        Start-Sleep -Seconds 2
        if(@(Get-NetUDPEndpoint -LocalPort 4433 -ErrorAction SilentlyContinue).Count){throw 'Old UDP sockets remain'}
        $env:KVPN_LAB_POLICY_ORGANIZATION='lab-org'
        $env:KVPN_LAB_POLICY_STATE=Join-Path $root 'state\policy-journal'
        $env:KVPN_LAB_POLICY_JOURNAL_KEY=Join-Path $private 'journal-key.bin'
        $env:KVPN_LAB_ALLOWED_PEERS='198.18.10.3,198.18.20.3'
        $env:KVPN_LAB_REQUIRE_CLIENT_CRL='LAB_ONLY'
        $env:KVPN_LAB_CLIENT_CRL=Join-Path $private 'ca.crl'
        $env:KVPN_LAB_FRAME_TRACE='LAB_ONLY'
        $args=@('198.18.10.1:4433',(Join-Path $private 'server-a.der'),(Join-Path $private 'server-a.key.der'),(Join-Path $private 'ca.der'),(Join-Path $private 'policy.json'),(Join-Path $private 'policy.sig'),(Join-Path $private 'public.bin'),'--second-listen','198.18.20.1:4433','--second-server-cert',(Join-Path $private 'server-b.der'),'--second-server-key',(Join-Path $private 'server-b.key.der'))
        $new=Start-Process -FilePath $bin -ArgumentList $args -WindowStyle Hidden -RedirectStandardOutput $stdout -RedirectStandardError $stderr -PassThru
        Start-Sleep -Seconds 3
        $sockets=@(Get-NetUDPEndpoint -LocalPort 4433 | Select-Object LocalAddress,LocalPort,OwningProcess)
        if($new.HasExited -or $sockets.Count -ne 2 -or @($sockets|Where-Object OwningProcess -ne $new.Id).Count){throw 'Traced server startup failed'}
        [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');OldPid=5928;NewPid=$new.Id;ServerHash=(Get-FileHash $bin -Algorithm SHA256).Hash;Sockets=$sockets;Stdout=@(Get-Content $stdout);Stderr=@(Get-Content $stderr);TraceEnabled='LAB_ONLY'}
    }
}
$result|ConvertTo-Json -Depth 6|Set-Content -LiteralPath (Join-Path $PSScriptRoot 'relay-frame-trace-start.json') -Encoding utf8
$result|Select-Object Utc,OldPid,NewPid,Sockets,Stderr,TraceEnabled|ConvertTo-Json -Depth 6
