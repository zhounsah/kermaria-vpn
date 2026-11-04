$ErrorActionPreference='Stop'
$creds=@{'QUAL'=Import-Clixml (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPNDISQual.cred.xml');'C2'=Import-Clixml (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPC2Disposable.cred.xml')}
$results=Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $creds -ScriptBlock {
    param($creds)
    foreach($role in @('QUAL','C2')){
        $id=if($role -eq 'QUAL'){[guid]'40900de7-8bf6-434e-8575-e626c52ecd14'}else{[guid]'69cc8775-23ae-4651-90e7-1804cf8ad68b'}
        Invoke-Command -VMId $id -Credential $creds[$role] -ArgumentList $role -ScriptBlock {
            param($role)
            $path='C:\LAB_ONLY\KVP-AGENT-p10c2-20261104-1351\logs\ethernet-trial2-'+$role+'.etl'
            if(Test-Path $path){throw 'Trace file already present'}
            $status=@(pktmon status 2>&1)
            $filters=@(pktmon filter list 2>&1)
            if(@($filters|Where-Object {$_ -match '198\.19|198\.18'}).Count){throw 'Existing packet filters'}
            $out=@(pktmon start --capture --comp nics --pkt-size 0 --flags 0x01e --file-name $path --file-size 50 --log-mode circular 2>&1)
            $code=$LASTEXITCODE
            if($code -ne 0){throw "Pktmon start failed: $code $out"}
            [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');Role=$role;Guest=$env:COMPUTERNAME;Path=$path;StartCode=$code;StartOutput=$out;Status=@(pktmon status 2>&1)}
        }
    }
}
$results|ConvertTo-Json -Depth 6|Set-Content -LiteralPath (Join-Path $PSScriptRoot 'pktmon-start-trial2.json') -Encoding utf8
$results|Select-Object Utc,Role,Guest,Path,StartCode,Status|ConvertTo-Json -Depth 5
