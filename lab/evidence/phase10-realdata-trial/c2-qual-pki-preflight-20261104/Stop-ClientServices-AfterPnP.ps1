$ErrorActionPreference='Stop'
$creds=@{'QUAL'=Import-Clixml (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPNDISQual.cred.xml');'C2'=Import-Clixml (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPC2Disposable.cred.xml')}
$results=Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $creds -ScriptBlock {
    param($creds)
    foreach($role in @('QUAL','C2')){
        $id=if($role -eq 'QUAL'){[guid]'40900de7-8bf6-434e-8575-e626c52ecd14'}else{[guid]'69cc8775-23ae-4651-90e7-1804cf8ad68b'}
        Invoke-Command -VMId $id -Credential $creds[$role] -ArgumentList $role -ScriptBlock {
            param($role)
            $before=Get-CimInstance Win32_Service -Filter "Name='KermariaVpnLabAgent'"
            $out=if($before.State -eq 'Running'){@(sc.exe stop KermariaVpnLabAgent 2>&1)}else{@('Service already stopped')}
            $code=if($before.State -eq 'Running'){$LASTEXITCODE}else{0}
            Start-Sleep -Seconds 4
            $after=Get-CimInstance Win32_Service -Filter "Name='KermariaVpnLabAgent'"
            $nic=Get-NetAdapter | Where-Object InterfaceDescription -like '*Kermaria*'
            $events=@(Get-WinEvent -LogName Application -MaxEvents 30 | Where-Object {$_.Properties.Count -gt 0 -and [string]$_.Properties[0].Value -like '*LAB_ONLY*'} | Sort-Object RecordId | ForEach-Object {[pscustomobject]@{RecordId=$_.RecordId;RawJson=[string]$_.Properties[0].Value}})
            [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');Role=$role;Guest=$env:COMPUTERNAME;Before=($before|Select-Object State,ProcessId);ScCode=$code;ScOutput=$out;After=($after|Select-Object State,ProcessId);Miniport=($nic|Select-Object Name,ifIndex,MacAddress,Status);LastEvents=$events}
        }
    }
}
$results|ConvertTo-Json -Depth 8|Set-Content -LiteralPath (Join-Path $PSScriptRoot 'client-services-stop-after-pnp.json') -Encoding utf8
$results|Select-Object Utc,Role,ScCode,Before,After,Miniport,@{N='LastEvents';E={@($_.LastEvents|Select-Object -Last 6)}}|ConvertTo-Json -Depth 6
