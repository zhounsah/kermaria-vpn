$ErrorActionPreference='Stop'
$fixture=Join-Path $env:LOCALAPPDATA 'KermariaVPN\Phase10PolicySigning\mvp-20261104-1615'
$bin=Join-Path $env:LOCALAPPDATA 'KermariaVPN\BuildRuns\p10-reprise-quic-pki-20261104\cargo-target\release'
$map=[ordered]@{
    'kvp-server-lab.exe'='bin\kvp-server-lab.exe';'kvp-crl-host-lab.exe'='bin\kvp-crl-host-lab.exe'
    'ca.der'='private\ca.der';'ca.crl'='private\ca.crl';'server-a.der'='private\server-a.der';'server-a.key.der'='private\server-a.key.der'
    'server-b.der'='private\server-b.der';'server-b.key.der'='private\server-b.key.der';'policy.json'='private\policy.json';'policy.sig'='private\policy.sig'
    'public.bin'='private\public.bin';'journal-key.bin'='private\journal-key.bin';'policy-journal'='state\policy-journal';'crl-endpoints.json'='public\crl-endpoints.json'
}
$expected=@{}
foreach($name in $map.Keys){$source=if($name -like '*.exe'){Join-Path $bin $name}else{Join-Path $fixture $name};$expected[$name]=(Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash}
$cred=Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPP10Server.cred.xml')
$result=Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $cred,$map,$expected -ScriptBlock {
    param($cred,$map,$expected)
    $vm=Get-VM -Id ([guid]'c31f4734-7a60-4851-8925-a4c70175a0e1')
    if($vm.Name -ne 'KVP-P10-SERVER' -or $vm.State -ne 'Running'){throw 'Relay VM mismatch'}
    Invoke-Command -VMId $vm.Id -Credential $cred -ArgumentList $map,$expected -ScriptBlock {
        param($map,$expected)
        $root='C:\LAB_ONLY\KVP-MVP-20261104-1615'
        if($env:COMPUTERNAME -ne 'WIN-A23GHFAEL9P' -or -not (Get-Acl -LiteralPath $root).AreAccessRulesProtected){throw 'Relay guest/path mismatch'}
        $rows=@(foreach($name in $map.Keys){$p=Join-Path $root $map[$name];[pscustomobject]@{Name=$name;Bytes=(Get-Item -LiteralPath $p).Length;SHA256=(Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash;MatchesExpected=((Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash -eq $expected[$name])}})
        $publicCrl=(Get-FileHash -LiteralPath (Join-Path $root 'public\ca.crl') -Algorithm SHA256).Hash
        $policy=Get-Content -LiteralPath (Join-Path $root 'private\policy.json') -Raw|ConvertFrom-Json
        [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');Guest=$env:COMPUTERNAME;Root=$root;Files=$rows;PublicCrlMatches=($publicCrl -eq $expected['ca.crl']);PolicyExpiresUtc=[DateTimeOffset]::FromUnixTimeSeconds([long]$policy.expires_at).UtcDateTime.ToString('o');UDP4433=@(Get-NetUDPEndpoint -LocalPort 4433 -ErrorAction SilentlyContinue);TCP18080=@(Get-NetTCPConnection -LocalPort 18080 -State Listen -ErrorAction SilentlyContinue)}
    }
}
$result|ConvertTo-Json -Depth 7|Set-Content -LiteralPath (Join-Path $PSScriptRoot 'relay-stage-verified.json') -Encoding utf8
if(@($result.Files|Where-Object {-not $_.MatchesExpected}).Count -ne 0 -or -not $result.PublicCrlMatches){throw 'Relay stage hash mismatch'}
$result|Select-Object Utc,Guest,Root,@{N='FilesVerified';E={@($_.Files).Count}},PublicCrlMatches,PolicyExpiresUtc|ConvertTo-Json
