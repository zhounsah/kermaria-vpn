[CmdletBinding()]
param([Parameter(Mandatory)][ValidateSet('Prepare','Server','Enroll','Client','Verify','RollbackIdentity','RestoreRuntime')][string]$Action)
$ErrorActionPreference='Stop'
$project='C:\Users\zhounsah\Documents\Dev\Kermaria VPN'
$workspace=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
$out=Join-Path $workspace 'docs/evidence/certs90-g0-g8-20261114/migration'
$bridge=Join-Path $project '.codex/qualification/managed-adapters-chat-20261111/Invoke-KVP-LabGuest.ps1'
New-Item -ItemType Directory -Force $out|Out-Null
function Guest([string]$Role,[scriptblock]$Code,[string]$Name){
    $json=& $bridge -Role $Role -ScriptBlock $Code
    $parsed=$json|ConvertFrom-Json
    [IO.File]::WriteAllText((Join-Path $out ($Name+'.json')),[string]$json+"`n",[Text.UTF8Encoding]::new($false))
    $parsed
}
if($Action -eq 'Prepare'){
    $certs=Join-Path $workspace 'docs/evidence/certs90-g0-g8-20261114/certificates'
    $public=[ordered]@{newCsrDer=[Convert]::ToBase64String([IO.File]::ReadAllBytes("$certs\new-request.der"));oldCsrDer=[Convert]::ToBase64String([IO.File]::ReadAllBytes("$certs\old-request.der"));newCertificateDer=[Convert]::ToBase64String([IO.File]::ReadAllBytes("$certs\newCert.cer"));oldCertificateDer=[Convert]::ToBase64String([IO.File]::ReadAllBytes("$certs\oldCert.cer"))}
    $encoded=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($public|ConvertTo-Json -Compress)))
    $prepareController={
        $root='C:\LAB_ONLY\certs90-g0-g8-20261114'
        if(Test-Path "$root\rotation-public.json"){throw 'PRESERVE_PREPARED_MIGRATION'}
        if(!(Get-Content "$root\system-proof.json" -Raw|ConvertFrom-Json).pass){throw 'SYSTEM_PROOF_REQUIRED'}
        $config='C:\ProgramData\KermariaVPN\DEV\ControlApi\service.json'
        $settings=Get-Content $config -Raw|ConvertFrom-Json
        if($settings.machine.serverCertificateSha256 -ne '0c8bacc480a5a45c9dbcf52f6335456beb4947038c45ba7ec9900bceda99d37b'){throw 'PRESERVE_DIFFERENT_SERVER_BINDING'}
        $state=Invoke-RestMethod 'http://127.0.0.1:5088/api/v1/managed-adapters/KVP-SPEED8-CLI' -Headers @{Authorization='Bearer '+$settings.adminToken}
        if($state.snapshot.scope.enrollmentId -ne '9f2c53e7-20cf-4845-8f8a-1e7a9fb5e837' -or $state.snapshot.desired.revision -ne 10 -or $state.snapshot.applied.revision -ne 10 -or
            @($state.snapshot.operations|Where-Object {$_.result.status -eq 'pending'}).Count -ne 0 -or @($state.snapshot.lastObservation.sessions).Count -ne 0){throw 'QUIESCENT_REVISION_10_REQUIRED'}
        Copy-Item -LiteralPath $config -Destination "$root\api-settings.before.json"
        [IO.File]::WriteAllBytes("$root\rotation-public.json",[Convert]::FromBase64String('PUBLIC_BASE64'))
        [pscustomobject]@{utc=[DateTimeOffset]::UtcNow.ToString('o');scope=$state.snapshot.scope;desired=$state.snapshot.desired.revision;applied=$state.snapshot.applied.revision;online=$state.online;settingsBeforeSha256=(Get-FileHash $config).Hash;privateSettingsRetainedInsideGuest=$true}|ConvertTo-Json -Depth 5
    }
    Guest Controller ([scriptblock]::Create($prepareController.ToString().Replace('PUBLIC_BASE64',$encoded))) 'prepare-controller'|Out-Null
    Guest Client {
        $root='C:\LAB_ONLY\certs90-g0-g8-20261114';$channel='C:\ProgramData\KermariaVpnL3Active\ManagedAdapters\managed-channel.json'
        $profile='C:\ProgramData\KermariaVpnL3Active\profiles.json';$hosts='C:\Windows\System32\drivers\etc\hosts'
        if(Test-Path "$root\channel.before.json"){throw 'PRESERVE_PREPARED_CLIENT'}
        $c=Get-Content $channel -Raw|ConvertFrom-Json
        if($c.client_certificate_sha256 -ne 'f2bbbd5b73e5d6ce53411ac313b0f373fd34187bc91b0d94b19ce5f76668dcd0' -or
            $c.server_certificate_sha256 -ne '0c8bacc480a5a45c9dbcf52f6335456beb4947038c45ba7ec9900bceda99d37b'){throw 'PRESERVE_DIFFERENT_CLIENT_BINDING'}
        if(@(Get-NetIPAddress -AddressFamily IPv4|Where-Object IPAddress -eq '10.254.88.2').Count){throw 'PRESERVE_ACTIVE_TUNNEL'}
        Copy-Item $channel "$root\channel.before.json";Copy-Item $profile "$root\profiles.before.json";Copy-Item $hosts "$root\hosts.before"
        $bytes=[IO.File]::ReadAllBytes($hosts);$text=[IO.File]::ReadAllText($hosts)
        $matches=@($text -split "`r?`n"|Where-Object {$_ -notmatch '^\s*#' -and ($_ -split '#')[0] -match '(?i)(^|\s)KVP-MCTRL-LAB\.lab\.home\.bzh(\s|$)'})
        if(@($matches|Where-Object {$_ -notmatch '^\s*198\.18\.10\.1\s'}).Count){throw 'PRESERVE_CONFLICTING_LAB_HOST_MAPPING'}
        if($matches.Count -eq 0){
            $encoding=if($bytes.Length -gt 1 -and $bytes[0] -eq 255 -and $bytes[1] -eq 254){[Text.Encoding]::Unicode}elseif($bytes.Length -gt 1 -and $bytes[0] -eq 254 -and $bytes[1] -eq 255){[Text.Encoding]::BigEndianUnicode}else{[Text.Encoding]::UTF8}
            $tail=$encoding.GetBytes("`r`n198.18.10.1 KVP-MCTRL-LAB.lab.home.bzh # KVP-CERTS90-LAB-20261114`r`n")
            $file=[IO.File]::Open($hosts,[IO.FileMode]::Append,[IO.FileAccess]::Write,[IO.FileShare]::Read)
            try{$file.Write($tail,0,$tail.Length);$file.Flush($true)}finally{$file.Dispose()}
        }
        $resolved=@([Net.Dns]::GetHostAddresses('KVP-MCTRL-LAB.lab.home.bzh')|Where-Object AddressFamily -eq 'InterNetwork'|ForEach-Object ToString)
        if($resolved.Count -ne 1 -or $resolved[0] -ne '198.18.10.1'){throw 'LAB_DNS_RESOLUTION_NOT_EXACT'}
        [pscustomobject]@{utc=[DateTimeOffset]::UtcNow.ToString('o');hostsBeforeSha256=(Get-FileHash "$root\hosts.before").Hash;hostsAfterSha256=(Get-FileHash $hosts).Hash;labMappingAdded=($matches.Count -eq 0);resolved=$resolved;channelBeforeSha256=(Get-FileHash $channel).Hash;profilesBeforeSha256=(Get-FileHash $profile).Hash;globalDnsOrProductionChanged=$false}|ConvertTo-Json -Depth 5
    } 'prepare-client'|Out-Null
}
elseif($Action -eq 'Server'){
    Guest Client {Stop-Service KermariaVpnTunnel;(Get-Service KermariaVpnTunnel).WaitForStatus('Stopped',[TimeSpan]::FromSeconds(20));[pscustomobject]@{utc=[DateTimeOffset]::UtcNow.ToString('o');service='KermariaVpnTunnel';state=(Get-Service KermariaVpnTunnel).Status.ToString()}|ConvertTo-Json} 'freeze-client'|Out-Null
    Guest Controller {
        $root='C:\LAB_ONLY\certs90-g0-g8-20261114';$target='C:\Program Files\KermariaVPN\ControlApiLab';$before="$root\api-before"
        $payload='C:\LAB_ONLY\speed8-tunnel-20261112\certs90-api-20261114';$config='C:\ProgramData\KermariaVPN\DEV\ControlApi\service.json'
        foreach($p in @($root,$target,$before,$payload,$config)){if([IO.Path]::GetFullPath($p) -cne $p){throw 'NON_CANONICAL_TARGET'};if((Test-Path $p) -and ((Get-Item $p -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'REPARSE_TARGET'}}
        if(Test-Path $before){throw 'PRESERVE_API_BACKUP'}
        $manifest=Get-Content "$payload\manifest.json" -Raw|ConvertFrom-Json
        if($manifest.sourceCommit -ne '686327ae7152d3c5b7910ddec5e19ef4c1135077'){throw 'CANDIDATE_SOURCE_MISMATCH'}
        foreach($file in $manifest.files){$path=[IO.Path]::GetFullPath((Join-Path $payload $file.path));if(!$path.StartsWith($payload+'\',[StringComparison]::OrdinalIgnoreCase) -or (Get-FileHash $path).Hash -ne $file.sha256){throw 'CANDIDATE_FILE_MISMATCH'}}
        Copy-Item -LiteralPath "$target\wwwroot" -Destination "$payload\wwwroot" -Recurse
        Set-Acl -LiteralPath "$payload\wwwroot\crl" -AclObject (Get-Acl "$target\wwwroot\crl")
        $settings=Get-Content $config -Raw|ConvertFrom-Json
        if($settings.machine.serverCertificateSha256 -ne '0c8bacc480a5a45c9dbcf52f6335456beb4947038c45ba7ec9900bceda99d37b'){throw 'PRESERVE_CHANGED_SERVER'}
        $acl=Get-Acl $config
        $settings.machine.serverCertificateSha256='2b8870b077da114ad0ce7b6832b674085db35cca451df61f400acab01dbfaf66'
        $settings.machine|Add-Member -NotePropertyName serverDnsName -NotePropertyValue 'KVP-MCTRL-LAB.lab.home.bzh'
        Stop-Service KermariaVpnControlApiLab
        (Get-Service KermariaVpnControlApiLab).WaitForStatus('Stopped',[TimeSpan]::FromSeconds(20))
        Move-Item -LiteralPath $target -Destination $before
        try{
            Move-Item -LiteralPath $payload -Destination $target
            $temporary=Join-Path (Split-Path $config) 'service.certs90.tmp'
            if(Test-Path $temporary){throw 'PRESERVE_EXISTING_CONFIG_TEMP'}
            [IO.File]::WriteAllText($temporary,($settings|ConvertTo-Json -Depth 12),[Text.UTF8Encoding]::new($false));Set-Acl $temporary $acl
            Move-Item -LiteralPath $temporary -Destination $config -Force
            Start-Service KermariaVpnControlApiLab
            (Get-Service KermariaVpnControlApiLab).WaitForStatus('Running',[TimeSpan]::FromSeconds(20))
        }catch{
            if((Get-Service KermariaVpnControlApiLab).Status -ne 'Stopped'){Stop-Service KermariaVpnControlApiLab}
            if(Test-Path $target){Move-Item -LiteralPath $target -Destination "$root\api-failed"}
            Move-Item -LiteralPath $before -Destination $target
            Copy-Item "$root\api-settings.before.json" $config -Force;Set-Acl $config $acl
            Start-Service KermariaVpnControlApiLab
            throw 'CANDIDATE_START_FAILED_BASELINE_RESTORED'
        }
        Start-ScheduledTask 'KVP-LAB-SignedCRL-Validate-20261111'
        [pscustomobject]@{utc=[DateTimeOffset]::UtcNow.ToString('o');sourceCommit=$manifest.sourceCommit;apiDllSha256=(Get-FileHash "$target\Kermaria.ControlApi.dll").Hash;service=Get-CimInstance Win32_Service -Filter "Name='KermariaVpnControlApiLab'"|Select-Object State,ProcessId;serverPin=$settings.machine.serverCertificateSha256;serverDnsName=$settings.machine.serverDnsName;oldBinariesPreserved=$before;privateSettingsExported=$false}|ConvertTo-Json -Depth 5
    } 'activate-server'|Out-Null
}
elseif($Action -in @('Enroll','RollbackIdentity')){
    $direction=if($Action -eq 'Enroll'){'new'}else{'old'}
    $code={
        $direction='ROTATION_DIRECTION';$root='C:\LAB_ONLY\certs90-g0-g8-20261114'
        $public=Get-Content "$root\rotation-public.json" -Raw|ConvertFrom-Json
        $settings=Get-Content 'C:\ProgramData\KermariaVPN\DEV\ControlApi\service.json' -Raw|ConvertFrom-Json
        $headers=@{Authorization='Bearer '+$settings.adminToken;'X-Action-Reason'='Rotation approuvee certificats LAB 90 jours G0-G8'}
        $url='http://127.0.0.1:5088';$client='KVP-SPEED8-CLI';$events=[Collections.Generic.List[object]]::new()
        function Post($path,$body){$headers['Idempotency-Key']=[guid]::NewGuid().ToString('D');Invoke-RestMethod ($url+$path) -Headers $headers -Method Post -ContentType application/json -Body ([Text.Encoding]::UTF8.GetBytes(($body|ConvertTo-Json -Depth 6 -Compress))) -TimeoutSec 20}
        $existing=Invoke-RestMethod ($url+'/api/v1/updates/enrollments') -Headers $headers
        $active=@($existing.enrollments|Where-Object {$_.clientId -eq $client -and $_.status -ne 'revoked'})
        $expected=if($direction -eq 'new'){'f2bbbd5b73e5d6ce53411ac313b0f373fd34187bc91b0d94b19ce5f76668dcd0'}else{'9bbaba5591e91d41e1bc93df56ee8ad69b22dcecc2724b616571a045e2b181ed'}
        if($direction -eq 'new'){
            if($active.Count -ne 1 -or $active[0].status -ne 'approved' -or $active[0].certificateSha256 -ne $expected){throw 'PRESERVE_DIFFERENT_ENROLLMENT_AUTHORITY'}
        }else{
            if($active.Count -gt 1){throw 'AMBIGUOUS_ROLLBACK_AUTHORITY'}
            $intent=Get-Content "$root\rotation-new-intent.json" -Raw|ConvertFrom-Json
            if($active.Count -eq 1 -and $active[0].requestId -ne $intent.newRequestId){throw 'PRESERVE_UNRELATED_APPROVAL'}
        }
        $request=[guid]::NewGuid().ToString('D')
        $csr=if($direction -eq 'new'){$public.newCsrDer}else{$public.oldCsrDer}
        $der=if($direction -eq 'new'){$public.newCertificateDer}else{$public.oldCertificateDer}
        [pscustomobject]@{direction=$direction;priorRequestId=if($active.Count){$active[0].requestId}else{$null};newRequestId=$request;startedUtc=[DateTimeOffset]::UtcNow.ToString('o')}|ConvertTo-Json|Set-Content "$root\rotation-$direction-intent.json" -Encoding utf8
        if($active.Count){$events.Add((Post ('/api/v1/updates/enrollments/'+$active[0].requestId+'/revoke') @{}))}
        $events.Add((Post '/api/v1/updates/enrollments/requests' @{clientId=$client;requestId=$request;csrDerBase64=$csr}))
        $events.Add((Post ('/api/v1/updates/enrollments/'+$request+'/approve') @{certificateDerBase64=$der}))
        $cert=[Security.Cryptography.X509Certificates.X509Certificate2]::new([Convert]::FromBase64String($der))
        try{$expires=$cert.NotAfter.ToUniversalTime().AddMinutes(-5).ToString('o')}finally{$cert.Dispose()}
        $body=@{enrollment_id='9f2c53e7-20cf-4845-8f8a-1e7a9fb5e837';certificate_request_id=$request;expected_current_pin=$expected;certificate_der_base64=$der;expires_at=$expires}
        $binding=Invoke-RestMethod ($url+'/api/v1/managed-adapters/'+$client+'/enrollment-file') -Headers $headers
        $desiredPin=if($direction -eq 'new'){'9bbaba5591e91d41e1bc93df56ee8ad69b22dcecc2724b616571a045e2b181ed'}else{'f2bbbd5b73e5d6ce53411ac313b0f373fd34187bc91b0d94b19ce5f76668dcd0'}
        if($binding.clientCertificateSha256 -eq $desiredPin -and $direction -eq 'old'){$result=@{state='original_managed_pin_preserved'}}else{
            if($binding.clientCertificateSha256 -ne $expected){throw 'PRESERVE_DIFFERENT_MANAGED_PIN'}
            $result=Invoke-RestMethod ($url+'/api/v1/managed-adapters/'+$client+'/certificate') -Headers $headers -Method Put -ContentType application/json -Body ([Text.Encoding]::UTF8.GetBytes(($body|ConvertTo-Json -Compress))) -TimeoutSec 20
        }
        $state=Invoke-RestMethod ($url+'/api/v1/managed-adapters/'+$client) -Headers $headers
        if($state.snapshot.desired.revision -ne 10 -or $state.snapshot.applied.revision -ne 10){throw 'MANAGED_REVISION_CHANGED'}
        [pscustomobject]@{utc=[DateTimeOffset]::UtcNow.ToString('o');direction=$direction;events=$events;binding=$result;scope=$state.snapshot.scope;desired=$state.snapshot.desired.revision;applied=$state.snapshot.applied.revision;authorityJournalReset=$false;rustPolicyChanged=$false}|ConvertTo-Json -Depth 10
    }
    Guest Controller ([scriptblock]::Create($code.ToString().Replace('ROTATION_DIRECTION',$direction))) ('enroll-'+$direction)|Out-Null
}
elseif($Action -eq 'Client'){
    Guest Client {
        $root='C:\LAB_ONLY\certs90-g0-g8-20261114';$file='C:\ProgramData\KermariaVpnL3Active\ManagedAdapters\managed-channel.json'
        if((Get-Service KermariaVpnTunnel).Status -ne 'Stopped'){throw 'FROZEN_CLIENT_REQUIRED'}
        $acl=Get-Acl $file;$settings=Get-Content $file -Raw|ConvertFrom-Json
        if($settings.client_certificate_sha256 -ne 'f2bbbd5b73e5d6ce53411ac313b0f373fd34187bc91b0d94b19ce5f76668dcd0'){throw 'PRESERVE_CHANGED_CLIENT'}
        $settings.client_certificate_sha256='9bbaba5591e91d41e1bc93df56ee8ad69b22dcecc2724b616571a045e2b181ed'
        $settings.server_certificate_sha256='2b8870b077da114ad0ce7b6832b674085db35cca451df61f400acab01dbfaf66'
        $settings.endpoint='wss://KVP-MCTRL-LAB.lab.home.bzh:5089/machine/v1/managed-adapters/channel'
        $temporary=Join-Path (Split-Path $file) 'managed-channel.certs90.tmp'
        if(Test-Path $temporary){throw 'PRESERVE_CLIENT_CONFIG_TEMP'}
        [IO.File]::WriteAllText($temporary,($settings|ConvertTo-Json -Depth 8),[Text.UTF8Encoding]::new($false));Set-Acl $temporary $acl
        Move-Item -LiteralPath $temporary -Destination $file -Force
        Start-Service KermariaVpnTunnel
        Start-ScheduledTask 'KVP-LAB-SignedCRL-Validate-20261111'
        [pscustomobject]@{utc=[DateTimeOffset]::UtcNow.ToString('o');channel=$settings|Select-Object scope,endpoint,server_certificate_sha256,client_certificate_sha256;service=(Get-Service KermariaVpnTunnel).Status.ToString();dataAuthorizationChanged=$false}|ConvertTo-Json -Depth 6
    } 'activate-client'|Out-Null
}
elseif($Action -eq 'Verify'){
    Guest Controller {
        $settings=Get-Content 'C:\ProgramData\KermariaVPN\DEV\ControlApi\service.json' -Raw|ConvertFrom-Json
        $headers=@{Authorization='Bearer '+$settings.adminToken};$deadline=[DateTimeOffset]::UtcNow.AddSeconds(60)
        do{$state=Invoke-RestMethod 'http://127.0.0.1:5088/api/v1/managed-adapters/KVP-SPEED8-CLI' -Headers $headers; if(!$state.online){Start-Sleep -Seconds 2}}while(!$state.online -and [DateTimeOffset]::UtcNow -lt $deadline)
        [pscustomobject]@{utc=[DateTimeOffset]::UtcNow.ToString('o');online=$state.online;scope=$state.snapshot.scope;desired=$state.snapshot.desired.revision;applied=$state.snapshot.applied.revision;observation=$state.snapshot.lastObservation;receivedAt=$state.snapshot.lastObservationReceivedAt;serverPin=$settings.machine.serverCertificateSha256;serverDnsName=$settings.machine.serverDnsName;enrollments=Invoke-RestMethod http://127.0.0.1:5088/api/v1/updates/enrollments -Headers $headers;crl=Get-Content 'C:\ProgramData\KermariaVPN\LAB-MTLS-20261111\crl-sync-state\last-status.json' -Raw|ConvertFrom-Json}|ConvertTo-Json -Depth 12
        if(!$state.online){throw 'NEW_CERTIFICATE_CHANNEL_NOT_ONLINE'}
    } 'verify-new-channel'|Out-Null
}
elseif($Action -eq 'RestoreRuntime'){
    Guest Client {Stop-Service KermariaVpnTunnel;(Get-Service KermariaVpnTunnel).WaitForStatus('Stopped',[TimeSpan]::FromSeconds(20));[pscustomobject]@{frozen=$true}|ConvertTo-Json} 'rollback-freeze-client'|Out-Null
    Guest Controller {
        $root='C:\LAB_ONLY\certs90-g0-g8-20261114';$target='C:\Program Files\KermariaVPN\ControlApiLab';$before="$root\api-before"
        $config='C:\ProgramData\KermariaVPN\DEV\ControlApi\service.json';$settings=Get-Content $config -Raw|ConvertFrom-Json
        $headers=@{Authorization='Bearer '+$settings.adminToken}
        $binding=Invoke-RestMethod http://127.0.0.1:5088/api/v1/managed-adapters/KVP-SPEED8-CLI/enrollment-file -Headers $headers
        if($binding.clientCertificateSha256 -ne 'f2bbbd5b73e5d6ce53411ac313b0f373fd34187bc91b0d94b19ce5f76668dcd0'){throw 'RESTORE_ORIGINAL_APPROVED_IDENTITY_FIRST'}
        if(!(Test-Path $before) -or (Test-Path "$root\api-candidate-retained")){throw 'PRESERVE_ROLLBACK_TARGETS'}
        foreach($p in @($target,$before,"$root\api-candidate-retained")){if([IO.Path]::GetFullPath($p) -cne $p){throw 'NON_CANONICAL_ROLLBACK_TARGET'}}
        $acl=Get-Acl $config
        Stop-Service KermariaVpnControlApiLab;(Get-Service KermariaVpnControlApiLab).WaitForStatus('Stopped',[TimeSpan]::FromSeconds(20))
        Move-Item -LiteralPath $target -Destination "$root\api-candidate-retained";Move-Item -LiteralPath $before -Destination $target
        Copy-Item "$root\api-settings.before.json" $config -Force;Set-Acl $config $acl
        Start-Service KermariaVpnControlApiLab;Start-ScheduledTask 'KVP-LAB-SignedCRL-Validate-20261111'
        [pscustomobject]@{utc=[DateTimeOffset]::UtcNow.ToString('o');originalServerRestored=$true;historyReset=$false}|ConvertTo-Json
    } 'rollback-server'|Out-Null
    Guest Client {
        $root='C:\LAB_ONLY\certs90-g0-g8-20261114';$channel='C:\ProgramData\KermariaVpnL3Active\ManagedAdapters\managed-channel.json';$hosts='C:\Windows\System32\drivers\etc\hosts'
        $current=Get-Content $channel -Raw|ConvertFrom-Json
        if($current.client_certificate_sha256 -notin @('9bbaba5591e91d41e1bc93df56ee8ad69b22dcecc2724b616571a045e2b181ed','f2bbbd5b73e5d6ce53411ac313b0f373fd34187bc91b0d94b19ce5f76668dcd0')){throw 'PRESERVE_OTHER_CLIENT_CONFIG'}
        $acl=Get-Acl $channel;Copy-Item "$root\channel.before.json" $channel -Force;Set-Acl $channel $acl
        $profile='C:\ProgramData\KermariaVpnL3Active\profiles.json'
        if(Test-Path "$root\agent-before"){
            $expected=Get-Content "$root\profiles.before.json" -Raw|ConvertFrom-Json
            $p=@($expected.Profiles|Where-Object Id -eq 'speed8-l3')
            if($p.Count -ne 1){throw 'ROLLBACK_PROFILE_AMBIGUOUS'}
            $p[0].ClientSha256='9BBABA5591E91D41E1BC93DF56EE8AD69B22DCECC2724B616571A045E2B181ED';$p[0].TransportRemotePort=443
            $p[0]|Add-Member -NotePropertyName TlsEndpoints -NotePropertyValue @([pscustomobject]@{Address='198.18.10.1';Port=443}) -Force
            $actualProfile=Get-Content $profile -Raw|ConvertFrom-Json
            if(($actualProfile|ConvertTo-Json -Depth 12 -Compress) -cne ($expected|ConvertTo-Json -Depth 12 -Compress)){throw 'PRESERVE_CONCURRENT_DATA_PROFILE_CHANGE'}
            $service='C:\Program Files\Kermaria VPN\service';$retained="$root\agent-candidate-retained"
            foreach($path in @($service,"$root\agent-before",$retained)){if([IO.Path]::GetFullPath($path) -cne $path){throw 'NON_CANONICAL_AGENT_ROLLBACK'}}
            if(Test-Path $retained){throw 'PRESERVE_RETAINED_AGENT'}
            Move-Item -LiteralPath $service -Destination $retained;Move-Item -LiteralPath "$root\agent-before" -Destination $service
            $profileAcl=Get-Acl $profile;Copy-Item "$root\profiles.before.json" $profile -Force;Set-Acl $profile $profileAcl
        }
        $original=[IO.File]::ReadAllBytes("$root\hosts.before");$actual=[IO.File]::ReadAllBytes($hosts)
        if([Convert]::ToBase64String($actual) -cne [Convert]::ToBase64String($original)){
            $enc=if($original.Length -gt 1 -and $original[0] -eq 255 -and $original[1] -eq 254){[Text.Encoding]::Unicode}elseif($original.Length -gt 1 -and $original[0] -eq 254 -and $original[1] -eq 255){[Text.Encoding]::BigEndianUnicode}else{[Text.Encoding]::UTF8}
            $tail=$enc.GetBytes("`r`n198.18.10.1 KVP-MCTRL-LAB.lab.home.bzh # KVP-CERTS90-LAB-20261114`r`n")
            if([Convert]::ToBase64String([byte[]]($original+$tail)) -cne [Convert]::ToBase64String($actual)){throw 'PRESERVE_CONCURRENT_HOSTS_CHANGE'}
            [IO.File]::WriteAllBytes($hosts,$original)
        }
        Start-Service KermariaVpnTunnel;Start-ScheduledTask 'KVP-LAB-SignedCRL-Validate-20261111'
        [pscustomobject]@{utc=[DateTimeOffset]::UtcNow.ToString('o');originalClientRestored=$true;originalHostsSha256=(Get-FileHash $hosts).Hash;historyReset=$false}|ConvertTo-Json
    } 'rollback-client'|Out-Null
}
Write-Output "Certs90 migration: $Action completed; evidence $out"
