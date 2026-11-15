[CmdletBinding()]
param([Parameter(Mandatory)][ValidateSet('Start443','Management','Tls443','Stop443')][string]$Action)
$ErrorActionPreference='Stop'
$project='C:\Users\zhounsah\Documents\Dev\Kermaria VPN'
$workspace=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
$out=Join-Path $workspace 'docs/evidence/certs90-g0-g8-20261114/native'
$bridge=Join-Path $project '.codex/qualification/managed-adapters-chat-20261111/Invoke-KVP-LabGuest.ps1'
New-Item -ItemType Directory -Force $out|Out-Null
if($Action -eq 'Start443'){
    $client=[Convert]::ToBase64String([IO.File]::ReadAllBytes((Join-Path $workspace 'docs/evidence/certs90-g0-g8-20261114/certificates/client.cer')))
    $recipe={
        $root='C:\LAB_ONLY\certs90-g0-g8-20261114';$name='KVP-Certs90-TLS443-20261114'
        $exe='C:\LAB_ONLY\speed8-tunnel-20261112\certs90-tls443-server\kvp-tls443-diagnostic.exe'
        if((Get-FileHash $exe).Hash -ne 'EC9FF1A06CE33AE77E6343E5577B4D5954198F9F15D08643FAD739C5CC1FAC84'){throw 'TLS_DIAGNOSTIC_HASH_MISMATCH'}
        if(@(Get-NetTCPConnection -State Listen -LocalPort 443 -ErrorAction SilentlyContinue).Count -or (Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue) -or (Get-ScheduledTask $name -ErrorAction SilentlyContinue)){throw 'PRESERVE_EXISTING_443_RESOURCE'}
        [IO.File]::WriteAllBytes("$root\client.cer",[Convert]::FromBase64String('CLIENT_DER'))
        [IO.File]::WriteAllBytes("$root\server.cer",(Get-Item Cert:\LocalMachine\My\7D1F4B24C6E4DD23EE3B000F1C7DD8186EE58566).RawData)
        $ca=@(Get-ChildItem Cert:\LocalMachine\Root|Where-Object {$_.GetCertHashString('SHA256') -eq 'FEB7EFCD197400543841FCAD35AECD4E115BC6EBCD2D0098531713A2ECA74319'})
        if($ca.Count -ne 1){throw 'PINNED_ROOT_REQUIRED'}
        [IO.File]::WriteAllBytes("$root\ca.cer",$ca[0].RawData)
        $wrapper=@'
$ErrorActionPreference='Stop'
$root='C:\LAB_ONLY\certs90-g0-g8-20261114'
if($env:COMPUTERNAME -ne 'KVP-MCTRL-LAB' -or [Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18'){throw 'CONTROLLER_SYSTEM_ONLY'}
$exe='C:\LAB_ONLY\speed8-tunnel-20261112\certs90-tls443-server\kvp-tls443-diagnostic.exe'
$p=Start-Process -FilePath $exe -ArgumentList @("$root\server.cer","$root\client.cer","$root\ca.cer",'C:\LAB_ONLY\kvp-mtls-20261111\incoming\current-base.crl','300') -WindowStyle Hidden -PassThru -RedirectStandardOutput "$root\tls443-out.jsonl" -RedirectStandardError "$root\tls443-error.jsonl"
$null=$p.Handle
[pscustomobject]@{pid=$p.Id;startedUtc=[DateTimeOffset]::UtcNow.ToString('o');system=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value}|ConvertTo-Json|Set-Content "$root\tls443-process.json" -Encoding utf8
$p.WaitForExit();$p.ExitCode|Set-Content "$root\tls443-exit.txt"
'@
        [IO.File]::WriteAllText("$root\Run-Tls443.ps1",$wrapper,[Text.UTF8Encoding]::new($false))
        New-NetFirewallRule -Name $name -DisplayName 'KVP LAB certs90 diagnostic TCP443 only' -Direction Inbound -Action Allow -Protocol TCP -LocalAddress 198.18.10.1 -LocalPort 443 -RemoteAddress 198.18.10.2 -Profile Any|Out-Null
        $taskAction=New-ScheduledTaskAction -Execute powershell.exe -Argument ('-NoProfile -NonInteractive -File "'+$root+'\Run-Tls443.ps1"')
        Register-ScheduledTask -TaskName $name -Action $taskAction -Principal (New-ScheduledTaskPrincipal -UserId SYSTEM -LogonType ServiceAccount -RunLevel Highest)|Out-Null
        Start-ScheduledTask $name
        $deadline=[DateTimeOffset]::UtcNow.AddSeconds(25)
        do{Start-Sleep -Milliseconds 500;$listeners=@(Get-NetTCPConnection -State Listen -LocalPort 443 -ErrorAction SilentlyContinue)}while(!$listeners.Count -and [DateTimeOffset]::UtcNow -lt $deadline)
        [pscustomobject]@{utc=[DateTimeOffset]::UtcNow.ToString('o');mode='LAB_ONLY';kind='real_product_TLS_transport_diagnostic_not_VPN_engine';listener=$listeners|Select-Object LocalAddress,LocalPort,OwningProcess;output=[IO.File]::ReadAllLines("$root\tls443-out.jsonl");error=[IO.File]::ReadAllLines("$root\tls443-error.jsonl");grants=0;ttlSeconds=300;vpnQualified=$false}|ConvertTo-Json -Depth 6
        if(!$listeners.Count){throw 'TLS443_DIAGNOSTIC_DID_NOT_LISTEN'}
    }
    $json=& $bridge -Role Controller -ScriptBlock ([scriptblock]::Create($recipe.ToString().Replace('CLIENT_DER',$client)))
    [IO.File]::WriteAllText((Join-Path $out 'server-start.json'),[string]$json+"`n",[Text.UTF8Encoding]::new($false))
}
elseif($Action -in @('Management','Tls443')){
    $mode=if($Action -eq 'Management'){'management'}else{'tls443'}
    $recipe={
        $mode='RECIPE_MODE';$root='C:\LAB_ONLY\certs90-g0-g8-20261114';$name='KVP-Certs90-Probe-'+$mode
        $exe='C:\LAB_ONLY\speed8-tunnel-20261112\certs90-client-probe\Tls443Probe.exe'
        if(Get-ScheduledTask $name -ErrorAction SilentlyContinue){throw 'PRESERVE_EXISTING_PROBE_TASK'}
        $wrapper=@'
$ErrorActionPreference='Stop'
$root='C:\LAB_ONLY\certs90-g0-g8-20261114';$mode='RECIPE_MODE'
if($env:COMPUTERNAME -ne 'KVP-SPEED8-CLI' -or [Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18'){throw 'CLIENT_SYSTEM_ONLY'}
$exe='C:\LAB_ONLY\speed8-tunnel-20261112\certs90-client-probe\Tls443Probe.exe'
$cases=if($mode -eq 'management'){@('management','management-old-client f2bbbd5b73e5d6ce53411ac313b0f373fd34187bc91b0d94b19ce5f76668dcd0','management-no-client','management-wrong-server-pin 0c8bacc480a5a45c9dbcf52f6335456beb4947038c45ba7ec9900bceda99d37b')}else{@('positive','old-pin 0c8bacc480a5a45c9dbcf52f6335456beb4947038c45ba7ec9900bceda99d37b','bad-alpn','tls12','no-client')}
$results=@()
foreach($case in $cases){
    $arguments=$case -split ' ';$started=[DateTimeOffset]::UtcNow;$lines=@(& $exe @arguments);$exit=$LASTEXITCODE
    $events=@($lines|ForEach-Object{$_|ConvertFrom-Json})
    $results+=[pscustomobject]@{case=$case;startedUtc=$started.ToString('o');endedUtc=[DateTimeOffset]::UtcNow.ToString('o');exitCode=$exit;events=$events}
}
[IO.File]::WriteAllText("$root\probe-$mode.json",([pscustomobject]@{mode='LAB_ONLY';runAs=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value;exeSha256=(Get-FileHash $exe).Hash;results=$results;vpnQualified=$false}|ConvertTo-Json -Depth 12),[Text.UTF8Encoding]::new($false))
'@
        $wrapper=$wrapper.Replace('RECIPE_MODE',$mode)
        $file="$root\Run-Probe-$mode.ps1";[IO.File]::WriteAllText($file,$wrapper,[Text.UTF8Encoding]::new($false))
        Register-ScheduledTask -TaskName $name -Action (New-ScheduledTaskAction -Execute powershell.exe -Argument ('-NoProfile -NonInteractive -File "'+$file+'"')) -Principal (New-ScheduledTaskPrincipal -UserId SYSTEM -LogonType ServiceAccount -RunLevel Highest)|Out-Null
        try{
            Start-ScheduledTask $name;$deadline=[DateTimeOffset]::UtcNow.AddSeconds(115)
            do{Start-Sleep -Milliseconds 500;$state=(Get-ScheduledTask $name).State}while((!(Test-Path "$root\probe-$mode.json") -or $state -eq 'Running') -and [DateTimeOffset]::UtcNow -lt $deadline)
            if(!(Test-Path "$root\probe-$mode.json")){throw 'PROBE_RESULTS_UNAVAILABLE'}
            Get-Content "$root\probe-$mode.json" -Raw
        }finally{Unregister-ScheduledTask $name -Confirm:$false}
    }
    $json=& $bridge -Role Client -ScriptBlock ([scriptblock]::Create($recipe.ToString().Replace('RECIPE_MODE',$mode)))
    $null=$json|ConvertFrom-Json
    [IO.File]::WriteAllText((Join-Path $out ($mode+'-probes.json')),[string]$json+"`n",[Text.UTF8Encoding]::new($false))
}
else{
    $json=& $bridge -Role Controller -ScriptBlock {
        $root='C:\LAB_ONLY\certs90-g0-g8-20261114';$name='KVP-Certs90-TLS443-20261114'
        $metadata=Get-Content "$root\tls443-process.json" -Raw|ConvertFrom-Json
        $process=Get-Process -Id $metadata.pid -ErrorAction SilentlyContinue
        if($process){if($process.Path -ne 'C:\LAB_ONLY\speed8-tunnel-20261112\certs90-tls443-server\kvp-tls443-diagnostic.exe'){throw 'PRESERVE_UNRELATED_PROCESS'};Stop-Process -Id $metadata.pid -Force -Confirm:$false}
        if(Get-ScheduledTask $name -ErrorAction SilentlyContinue){Unregister-ScheduledTask $name -Confirm:$false}
        if(Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue){Remove-NetFirewallRule -Name $name}
        [pscustomobject]@{utc=[DateTimeOffset]::UtcNow.ToString('o');process=$metadata;output=[IO.File]::ReadAllLines("$root\tls443-out.jsonl");error=[IO.File]::ReadAllLines("$root\tls443-error.jsonl");listeners=@(Get-NetTCPConnection -State Listen -LocalPort 443 -ErrorAction SilentlyContinue|Select-Object LocalAddress,LocalPort);ownedFirewallRemaining=[bool](Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue);vpnQualified=$false}|ConvertTo-Json -Depth 8
    }
    [IO.File]::WriteAllText((Join-Path $out 'server-stop.json'),[string]$json+"`n",[Text.UTF8Encoding]::new($false))
}
Write-Output "Native TLS recipe $Action : evidence $out"
