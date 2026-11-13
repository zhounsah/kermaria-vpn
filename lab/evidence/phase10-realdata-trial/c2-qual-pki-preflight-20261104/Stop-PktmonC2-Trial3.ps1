$ErrorActionPreference='Stop'
$creds=@{'QUAL'=Import-Clixml (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPNDISQual.cred.xml');'C2'=Import-Clixml (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPC2Disposable.cred.xml')}
$results=Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $creds -ScriptBlock {
    param($creds)
    foreach($role in @('QUAL','C2')){
        $id=if($role -eq 'QUAL'){[guid]'40900de7-8bf6-434e-8575-e626c52ecd14'}else{[guid]'69cc8775-23ae-4651-90e7-1804cf8ad68b'}
        Invoke-Command -VMId $id -Credential $creds[$role] -ArgumentList $role -ScriptBlock {
            param($role)
            $root='C:\LAB_ONLY\KVP-AGENT-p10c2-20261104-1351\logs'
            $etl=Join-Path $root "ethernet-trial3-$role.etl"
            $pcap=Join-Path $root "ethernet-trial3-$role.pcapng"
            $txt=Join-Path $root "ethernet-trial3-$role.txt"
            if(-not (Test-Path $etl) -or (Test-Path $pcap) -or (Test-Path $txt)){throw 'Trace paths unexpected'}
            $stop=@(pktmon stop 2>&1);$stopCode=$LASTEXITCODE
            if($stopCode -ne 0){throw "Pktmon stop failed: $stop"}
            $pcapOut=@(pktmon etl2pcap $etl --out $pcap 2>&1);$pcapCode=$LASTEXITCODE
            $txtOut=@(pktmon etl2txt $etl --out $txt --brief 2>&1);$txtCode=$LASTEXITCODE
            if($pcapCode -ne 0 -or $txtCode -ne 0){throw "Pktmon conversion failed: pcap=$pcapCode txt=$txtCode"}
            [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');Role=$role;Guest=$env:COMPUTERNAME;StopCode=$stopCode;StopOutput=$stop;PcapCode=$pcapCode;PcapOutput=$pcapOut;TxtCode=$txtCode;TxtOutput=$txtOut;Files=@($etl,$pcap,$txt|ForEach-Object{[pscustomobject]@{Name=(Split-Path $_ -Leaf);Bytes=(Get-Item $_).Length;SHA256=(Get-FileHash $_ -Algorithm SHA256).Hash}})}
        }
    }
}
$results|ConvertTo-Json -Depth 7|Set-Content -LiteralPath (Join-Path $PSScriptRoot 'pktmon-stop-trial3.json') -Encoding utf8
$results|Select-Object Utc,Role,Guest,StopCode,PcapCode,TxtCode,Files|ConvertTo-Json -Depth 6
