$ErrorActionPreference = 'Stop'
$creds = @{
    QUAL = Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPNDISQual.cred.xml')
    C2 = Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPC2Disposable.cred.xml')
    Relay = Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPP10Server.cred.xml')
}
$endpoints = Get-Content (Join-Path $env:LOCALAPPDATA 'KermariaVPN\Phase10PolicySigning\p10c2-20261104-1351\crl-endpoints.json') -Raw | ConvertFrom-Json
$result = Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $creds,$endpoints.urls -ScriptBlock {
    param($creds,$urls)
    $ids = @{'QUAL'=[guid]'40900de7-8bf6-434e-8575-e626c52ecd14';'C2'=[guid]'69cc8775-23ae-4651-90e7-1804cf8ad68b';'Relay'=[guid]'c31f4734-7a60-4851-8925-a4c70175a0e1'}
    $relay = Invoke-Command -VMId $ids.Relay -Credential $creds.Relay -ScriptBlock {
        $root='C:\LAB_ONLY\KVP-P10D-C2-20261104-1351'
        $procs = @(Get-CimInstance Win32_Process | Where-Object ProcessId -in @(4364,5928) | Select-Object ProcessId,ExecutablePath)
        $udp = @(Get-NetUDPEndpoint -LocalPort 4433 -ErrorAction SilentlyContinue | Select-Object LocalAddress,LocalPort,OwningProcess)
        $tcp = @(Get-NetTCPConnection -LocalPort 18080 -State Listen -ErrorAction SilentlyContinue | Select-Object LocalAddress,LocalPort,OwningProcess)
        $rules = @(Get-NetFirewallRule -Name 'KVP-C2-*-1351' | Select-Object Name,Enabled,Direction,Action)
        [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');Procs=$procs;UDP=$udp;TCP=$tcp;Rules=$rules;ServerStdout=@(Get-Content (Join-Path $root 'logs\server.stdout.log') -Tail 12);ServerStderr=@(Get-Content (Join-Path $root 'logs\server.stderr.log') -Tail 12);CRLStdout=@(Get-Content (Join-Path $root 'logs\crl.stdout.log') -Tail 12)}
    }
    $expected = '3DC2C758B1393A2C15B90EA24D75FC746B1CE1A3094FF7DDD3BA5EE9F19D948E'
    $clients = foreach ($role in @('QUAL','C2')) {
        $url = if ($role -eq 'QUAL') { $urls[0] } else { $urls[1] }
        Invoke-Command -VMId $ids[$role] -Credential $creds[$role] -ArgumentList $role,$url,$expected -ScriptBlock {
            param($role,$url,$expected)
            $web = [Net.WebClient]::new()
            try { [byte[]]$bytes = $web.DownloadData($url) } finally { $web.Dispose() }
            $sha=[Security.Cryptography.SHA256]::Create()
            try { $hash=[BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-','') } finally { $sha.Dispose() }
            if ($hash -ne $expected) { throw 'CRL content hash mismatch' }
            [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');Role=$role;Url=$url;Bytes=$bytes.Length;SHA256=$hash}
        }
    }
    [pscustomobject]@{Relay=$relay;Clients=@($clients)}
}
$result | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $PSScriptRoot 'relay-and-cdp-readonly.json') -Encoding utf8
$result | Select-Object @{N='Relay';E={$_.Relay | Select-Object Utc,Procs,UDP,TCP,Rules}},Clients | ConvertTo-Json -Depth 7
