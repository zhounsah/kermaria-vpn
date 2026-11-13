$ErrorActionPreference='Stop'
$creds=@{'QUAL'=Import-Clixml (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPNDISQual.cred.xml');'C2'=Import-Clixml (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPC2Disposable.cred.xml');'Relay'=Import-Clixml (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPP10Server.cred.xml')}
$results=Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $creds -ScriptBlock {
    param($creds)
    $ids=@{'QUAL'=[guid]'40900de7-8bf6-434e-8575-e626c52ecd14';'C2'=[guid]'69cc8775-23ae-4651-90e7-1804cf8ad68b';'Relay'=[guid]'c31f4734-7a60-4851-8925-a4c70175a0e1'}
    $rows=foreach($role in @('QUAL','C2')){
        $min=if($role -eq 'QUAL'){639}else{122}
        Invoke-Command -VMId $ids[$role] -Credential $creds[$role] -ArgumentList $role,$min -ScriptBlock {
            param($role,$min)
            $svc=Get-CimInstance Win32_Service -Filter "Name='KermariaVpnLabAgent'"
            $nic=Get-NetAdapter | Where-Object InterfaceDescription -like '*Kermaria*'
            $events=@(Get-WinEvent -LogName Application -MaxEvents 1000 | Where-Object { $_.RecordId -gt $min -and $_.Properties.Count -gt 0 -and [string]$_.Properties[0].Value -like '*LAB_ONLY*' } | Sort-Object RecordId | ForEach-Object { [pscustomobject]@{RecordId=$_.RecordId;TimeCreated=$_.TimeCreated.ToUniversalTime().ToString('o');ProcessId=$_.ProcessId;RawJson=[string]$_.Properties[0].Value} })
            [pscustomobject]@{Role=$role;Utc=[DateTime]::UtcNow.ToString('o');Service=($svc|Select-Object State,ProcessId);Miniport=($nic|Select-Object Name,ifIndex,MacAddress,Status);Events=$events}
        }
    }
    $relay=Invoke-Command -VMId $ids.Relay -Credential $creds.Relay -ScriptBlock {
        $root='C:\LAB_ONLY\KVP-P10D-C2-20261104-1351'
        [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');ServerProcess=@(Get-CimInstance Win32_Process | Where-Object ProcessId -eq 4768 | Select-Object ProcessId,ExecutablePath);ServerStdout=@(Get-Content (Join-Path $root 'logs\server-trial3.stdout.log'));ServerStderr=@(Get-Content (Join-Path $root 'logs\server-trial3.stderr.log'));UDP=@(Get-NetUDPEndpoint -LocalPort 4433 | Select-Object LocalAddress,OwningProcess)}
    }
    [pscustomobject]@{Clients=@($rows);Relay=$relay}
}
$results|ConvertTo-Json -Depth 9|Set-Content -LiteralPath (Join-Path $PSScriptRoot 'active-sessions-trial3.json') -Encoding utf8
$results|Select-Object @{N='Clients';E={@($_.Clients|ForEach-Object{[pscustomobject]@{Role=$_.Role;Service=$_.Service;Miniport=$_.Miniport;EventCount=@($_.Events).Count;LastEvents=@($_.Events|Select-Object RecordId,RawJson -Last 6)}})}},@{N='Relay';E={$_.Relay|Select-Object Utc,ServerProcess,ServerStdout,ServerStderr,UDP}}|ConvertTo-Json -Depth 7
