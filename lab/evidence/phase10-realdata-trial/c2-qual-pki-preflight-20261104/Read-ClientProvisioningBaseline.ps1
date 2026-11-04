$ErrorActionPreference='Stop'
$creds=@{'QUAL'=Import-Clixml (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPNDISQual.cred.xml');'C2'=Import-Clixml (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPC2Disposable.cred.xml')}
$result=Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $creds -ScriptBlock {
    param($creds)
    $ids=@{'QUAL'=[guid]'40900de7-8bf6-434e-8575-e626c52ecd14';'C2'=[guid]'69cc8775-23ae-4651-90e7-1804cf8ad68b'}
    foreach($role in @('QUAL','C2')){
        Invoke-Command -VMId $ids[$role] -Credential $creds[$role] -ArgumentList $role -ScriptBlock {
            param($role)
            $root='C:\LAB_ONLY\KVP-AGENT-p10c2-20261104-1351'
            $svc=Get-CimInstance Win32_Service -Filter "Name='KermariaVpnLabAgent'"
            $envKey='HKLM:\SYSTEM\CurrentControlSet\Services\KermariaVpnLabAgent'
            $serviceEnv=if(Test-Path $envKey){(Get-ItemProperty -LiteralPath $envKey -Name Environment -ErrorAction SilentlyContinue).Environment}else{$null}
            $ca=@(Get-ChildItem Cert:\LocalMachine\Root | Where-Object Subject -like '*KVP Phase 10 isolated CA*' | Select-Object Thumbprint,Subject,NotAfter,HasPrivateKey)
            $client=@(Get-ChildItem Cert:\LocalMachine\My | Where-Object Subject -like '*KVP Phase 10 Client*' | Select-Object Thumbprint,Subject,NotAfter,HasPrivateKey)
            $exe=Join-Path $root 'package\Kermaria.Agent.exe'
            $msquic=Join-Path $root 'package\msquic.dll'
            [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');Role=$role;Guest=$env:COMPUTERNAME;Service=($svc|Select-Object Name,State,StartMode,StartName,PathName,ProcessId);ServiceEnvironment=$serviceEnv;SID=(sc.exe qsidtype KermariaVpnLabAgent 2>&1);Recovery=(sc.exe qfailure KermariaVpnLabAgent 2>&1);RootCA=$ca;ClientCerts=$client;ExeHash=(Get-FileHash $exe -Algorithm SHA256).Hash;ExeSignature=(Get-AuthenticodeSignature $exe).Status.ToString();MsQuicHash=(Get-FileHash $msquic -Algorithm SHA256).Hash;MsQuicSignature=(Get-AuthenticodeSignature $msquic).Status.ToString();PackageAclProtected=(Get-Acl $root).AreAccessRulesProtected}
        }
    }
}
$result|ConvertTo-Json -Depth 7|Set-Content -LiteralPath (Join-Path $PSScriptRoot 'client-provisioning-baseline.json') -Encoding utf8
$result|Select-Object Utc,Role,Guest,Service,RootCA,ClientCerts,ExeHash,ExeSignature,MsQuicSignature,PackageAclProtected|ConvertTo-Json -Depth 6
