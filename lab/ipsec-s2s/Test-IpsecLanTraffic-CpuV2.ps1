[CmdletBinding()]
param([string]$ExpectedManagementSha256,[string]$ExpectedManagementSignerThumbprint)
$ErrorActionPreference='Stop'

# Parse only the specifically named synthetic LAB peer/child; never read keys.
function Read-LabSa([string[]]$Lines) {
    $peer=$false;$child=$false;$ikeId=$null;$childId=$null;$reqid=$null;$inBytes=$null;$outBytes=$null;$inSpi=$null;$outSpi=$null;$local=$false;$remote=$false;$childCount=0;$ikeCount=0;$inCount=0;$outCount=0
    foreach($line in $Lines){
        if($line -match '^\S'){
            $peer=$false;$child=$false
            if($line -match '^kvp-lab-peer:'){$ikeCount++}
            if($line -match '^kvp-lab-peer:\s+#([0-9]+),\s+ESTABLISHED,\s+IKEv1,'){$peer=$true;$ikeId=$Matches[1]}
            continue
        }
        if($line -match '^\s+\S+:\s+#\d+,'){
            $child=$false
            if($peer -and $line -match '^\s+kvp-lab-net:'){
                $childCount++
                if($line -cmatch '^\s+kvp-lab-net:\s+#([0-9]+),\s+reqid\s+([0-9]+)(?:,\s+cpu\s+(-|0|[1-9][0-9]{0,9}))?,\s+INSTALLED,\s+TUNNEL(?:-in-UDP)?,\s+ESP:AES_CBC-256/'){
                    $candidateId=$Matches[1];$candidateReqid=$Matches[2];$cpu=$Matches[3];[UInt32]$cpuValue=0
                    if(-not $cpu -or $cpu -ceq '-' -or ([UInt32]::TryParse($cpu,[ref]$cpuValue) -and $cpuValue -lt [UInt32]::MaxValue)){$child=$true;$childId=$candidateId;$reqid=$candidateReqid}
                }
            }
            continue
        }
        if($peer -and $child){
            if($line -match '^\s+in\s+(?:0x)?([0-9a-fA-F]{8}),\s*([0-9]+)\s+bytes,'){$inSpi=$Matches[1].ToLowerInvariant();$inBytes=$Matches[2];$inCount++}
            if($line -match '^\s+out\s+(?:0x)?([0-9a-fA-F]{8}),\s*([0-9]+)\s+bytes,'){$outSpi=$Matches[1].ToLowerInvariant();$outBytes=$Matches[2];$outCount++}
            if($line -match '^\s+local\s+10\.245\.32\.0/24\s*$'){$local=$true}
            if($line -match '^\s+remote\s+10\.245\.31\.0/24\s*$'){$remote=$true}
        }
    }
    if($ikeCount -eq 0){return [pscustomobject]@{state='absent';reason='peer_ike_sa_absent'}}
    if($ikeCount -ne 1 -or $childCount -ne 1 -or -not $ikeId -or -not $childId -or -not $reqid -or -not $local -or -not $remote){return [pscustomobject]@{state='mismatch';reason='exact_ikev1_child_cipher_or_selectors_unconfirmed'}}
    [UInt64]$inValue=0;[UInt64]$outValue=0;[UInt32]$requestId=0
    if($inCount -ne 1 -or $outCount -ne 1 -or -not $inSpi -or -not $outSpi -or $inSpi -ceq '00000000' -or $outSpi -ceq '00000000' -or -not [UInt32]::TryParse([string]$reqid,[ref]$requestId) -or $requestId -eq 0 -or -not [UInt64]::TryParse([string]$inBytes,[ref]$inValue) -or -not [UInt64]::TryParse([string]$outBytes,[ref]$outValue)){return [pscustomobject]@{state='incomplete';reason='counters_or_spi_unavailable'}}
    [pscustomobject]@{state='observed';ikeId=$ikeId;childId=$childId;reqid=$reqid;inSpi=$inSpi;outSpi=$outSpi;inBytes=$inValue.ToString();outBytes=$outValue.ToString()}
}

function Get-LabTrafficVerdict($Tests,$Before,$After,[string]$RuntimeState) {
    $same=$Before.state -ceq 'observed' -and $After.state -ceq 'observed' -and $Before.ikeId -ceq $After.ikeId -and $Before.childId -ceq $After.childId -and $Before.reqid -ceq $After.reqid -and $Before.inSpi -ceq $After.inSpi -and $Before.outSpi -ceq $After.outSpi
    $grew=$same -and [UInt64]$After.inBytes -gt [UInt64]$Before.inBytes -and [UInt64]$After.outBytes -gt [UInt64]$Before.outBytes
    $verdict=if(@($Tests|Where-Object {$_.confirmedFailure}).Count){'FAIL'}elseif(@($Tests).Count -ne 2 -or @($Tests|Where-Object {$_.routeExit -ne 0 -or $_.pingExit -eq 255}).Count -or $Before.state -ceq 'unavailable' -or $After.state -ceq 'unavailable'){'BLOCKED'}elseif($Before.state -ceq 'absent' -or $After.state -ceq 'absent' -or $RuntimeState -ceq 'inactive'){'NO_SA'}elseif(@($Tests|Where-Object {-not $_.routeConfirmed -or -not $_.pingConfirmed}).Count){'FAIL'}elseif($RuntimeState -cne 'established' -or -not $grew){'PARTIAL'}else{'PASS_LAN_AND_SA'}
    [pscustomobject]@{verdict=$verdict;counterGrowthBothDirections=[bool]$grew}
}

function Test-ManagementIdentity($Evidence,[string]$ExpectedHash,[string]$ExpectedSigner) {
    if ($null -eq $Evidence -or $ExpectedHash -cnotmatch '^[A-Fa-f0-9]{64}$' -or $ExpectedSigner -cnotmatch '^[A-Fa-f0-9]{40}$') { return $false }
    $listeners=@($Evidence.listeners)
    return $Evidence.serviceName -ceq 'KermariaVpnServerManagement' -and $Evidence.serviceState -ceq 'Running' -and
        $Evidence.servicePid -gt 0 -and $Evidence.processPid -eq $Evidence.servicePid -and
        $Evidence.processCreation -and $Evidence.processCreation -ceq $Evidence.processCreationAfter -and
        $Evidence.processPath -and $Evidence.processPath -ceq $Evidence.processPathAfter -and
        [IO.Path]::GetFileName($Evidence.processPath) -ieq 'Kermaria.ControlApi.exe' -and
        $Evidence.servicePid -eq $Evidence.servicePidAfter -and $Evidence.serviceStateAfter -ceq 'Running' -and
        $Evidence.sha256 -ieq $ExpectedHash -and $Evidence.signature -ceq 'Valid' -and $Evidence.signer -ieq $ExpectedSigner -and
        $listeners.Count -eq 1 -and $listeners[0].address -ceq '127.0.0.1' -and $listeners[0].port -eq 19149 -and $listeners[0].pid -eq $Evidence.servicePid
}
function Test-SameManagementIdentity($Before,$After) {
    return $null -ne $Before -and $null -ne $After -and $Before.servicePid -eq $After.servicePid -and
        $Before.processCreation -ceq $After.processCreation -and $Before.processPath -ceq $After.processPath -and
        $Before.sha256 -ceq $After.sha256 -and $Before.signer -ceq $After.signer
}
function Test-PinnedJumpConfig([string[]]$Lines) {
    $global=@($Lines|Where-Object {$_ -match '^globalknownhostsfile\s+'})
    $known=@($Lines|Where-Object {$_ -match '^userknownhostsfile\s+'})
    $strict=@($Lines|Where-Object {$_ -match '^stricthostkeychecking\s+'})
    if($global.Count -ne 1 -or $known.Count -ne 1 -or $strict.Count -ne 1){return $false}
    $knownValue=($known[0] -replace '^userknownhostsfile\s+','').Trim().Replace('\','/')
    return $global[0] -match '^globalknownhostsfile\s+none\s*$' -and
        $strict[0] -match '^stricthostkeychecking\s+(true|yes)\s*$' -and
        $knownValue -ieq 'C:/KVP-IPSEC-S2S-LAB/lan-known-hosts'
}
function Test-JumpPreflight([int]$ExitCode,[string[]]$Lines) {
    return $ExitCode -eq 0 -and (Test-PinnedJumpConfig $Lines)
}
function Test-ConfirmedPingFailure($Ping) {
    if($null -eq $Ping -or $Ping.exitCode -ne 1){return $false}
    $summary=@($Ping.lines | Where-Object {$_ -cmatch '^3 packets transmitted, [0-2] (?:packets )?received,'})
    return $summary.Count -eq 1 -and (($Ping.lines -join "`n") -notmatch '(?i)\b(error|failed|unreachable|denied|invalid|warning)\b|sendmsg:|sendto:|cannot assign|operation not permitted')
}
function Resolve-LabGuestEvents($Events,[bool]$TransportFailed) {
    $seen=@($Events|Where-Object {$_.kind -ceq 'observed_failure'})
    $terminal=@($Events|Where-Object {$_.verdict -in @('PASS_LAN_AND_SA','PARTIAL','NO_SA','FAIL','BLOCKED')})
    $terminalFailures=@($terminal|Where-Object {$_.verdict -ceq 'FAIL'})
    if($terminalFailures.Count -gt 0){return $terminalFailures[0]}
    if($seen.Count -gt 0 -and ($TransportFailed -or $terminal.Count -ne 1 -or $terminal[0].verdict -cne 'FAIL')){
        return [pscustomobject]@{scope='LAN_AND_SA_ONLY';verdict='FAIL';reason='guest_execution_failed_after_observed_failure';failures=@($seen|ForEach-Object {[pscustomobject]@{reason=$_.reason;target=$_.target}});endUtc=[datetime]::UtcNow.ToString('o');captureVerified=$false}
    }
    if($TransportFailed -or $terminal.Count -ne 1){return [pscustomobject]@{scope='LAN_AND_SA_ONLY';verdict='BLOCKED';reason='guest_execution_failed';startUtc=$null;endUtc=[datetime]::UtcNow.ToString('o');captureVerified=$false}}
    return $terminal[0]
}

if($ExpectedManagementSha256 -cnotmatch '^[A-Fa-f0-9]{64}$' -or $ExpectedManagementSignerThumbprint -cnotmatch '^[A-Fa-f0-9]{40}$'){
    [pscustomobject]@{scope='LAN_AND_SA_ONLY';verdict='BLOCKED';reason='management_pin_required';captureVerified=$false}|ConvertTo-Json
    return
}

if($env:COMPUTERNAME -cne 'KERMARIA-SRV-01'){throw 'WRONG_HYPERV_HOST'}
$root='F:\KermariaVPN\VM\IPSEC-S2S-20261202';$out=Join-Path $root 'lan-traffic-ipsec-01.json'
if(Test-Path -LiteralPath $out){throw 'RECEIPT_EXISTS'}
$clients=@(@{id='47f3c7aa-8ea8-4e5c-a656-5230075727b4';name='KVP-IPSEC-S2S-CLIENT-A';sw='KVP-IPSEC-S2S-LAN-A'},@{id='b164f540-dab9-4a69-b7e1-76713a07c5f4';name='KVP-IPSEC-S2S-CLIENT-B';sw='KVP-IPSEC-S2S-LAN-B'})
foreach($c in $clients){$v=Get-VM -Id $c.id;$a=@(Get-VMNetworkAdapter -VM $v);if($v.Name -cne $c.name -or $v.State -ne 'Running' -or $a.Count -ne 1 -or $a[0].SwitchName -cne $c.sw -or (Get-VMSwitch -Id $a[0].SwitchId).SwitchType -ne 'Private'){throw 'CLIENT_SCOPE_MISMATCH'}}
$vm=Get-VM -Id '85e509cf-fc64-42de-92bd-f7aa3da20516';$peer=Get-VM -Id 'decccc50-034d-4743-a326-43788b270638'
if($vm.Name -cne 'KVP-IPSEC-S2S-WINDOWS' -or $peer.Name -cne 'KVP-IPSEC-S2S-LINUX' -or $vm.State -ne 'Running' -or $peer.State -ne 'Running'){throw 'VM_SCOPE_MISMATCH'}
foreach($check in @(@{vm=$vm;switches=@('KVP-IPSEC-S2S-WAN','KVP-IPSEC-S2S-LAN-A')},@{vm=$peer;switches=@('KVP-IPSEC-S2S-WAN','KVP-IPSEC-S2S-LAN-B')})){
    $adapters=@(Get-VMNetworkAdapter -VM $check.vm)
    if($adapters.Count -ne 2 -or @($adapters|Where-Object {$_.SwitchName -notin $check.switches -or (Get-VMSwitch -Id $_.SwitchId).SwitchType -ne 'Private'}).Count -or @($adapters.SwitchName|Sort-Object -Unique).Count -ne 2){throw 'NETWORK_SCOPE_MISMATCH'}
}
$vault=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KermariaQualification-IPsec-S2S'
$guest=Import-Clixml -LiteralPath (Join-Path $vault 'Server.cred.xml');$admin=Import-Clixml -LiteralPath (Join-Path $vault 'ProductAdminObserved.cred.xml')
$parser=${function:Read-LabSa}.ToString();$verdictParser=${function:Get-LabTrafficVerdict}.ToString()
$identityParser=${function:Test-ManagementIdentity}.ToString();$sameParser=${function:Test-SameManagementIdentity}.ToString();$failureParser=${function:Test-ConfirmedPingFailure}.ToString();$jumpParser=${function:Test-PinnedJumpConfig}.ToString();$jumpPreflightParser=${function:Test-JumpPreflight}.ToString()
$remoteEvents=[Collections.Generic.List[object]]::new()
$guestTransportFailed=$false
try {Invoke-Command -VMId $vm.Id -Credential $guest -ArgumentList $admin,$parser,$verdictParser,$identityParser,$sameParser,$failureParser,$jumpParser,$jumpPreflightParser,$ExpectedManagementSha256,$ExpectedManagementSignerThumbprint -ScriptBlock {
    param($credential,$parser,$verdictParser,$identityParser,$sameParser,$failureParser,$jumpParser,$jumpPreflightParser,$managementHash,$managementSigner)
    $ErrorActionPreference='Stop';Set-Item -Path function:Read-LabSa -Value ([scriptblock]::Create($parser));Set-Item -Path function:Get-LabTrafficVerdict -Value ([scriptblock]::Create($verdictParser))
    Set-Item function:Test-ManagementIdentity -Value ([scriptblock]::Create($identityParser));Set-Item function:Test-SameManagementIdentity -Value ([scriptblock]::Create($sameParser));Set-Item function:Test-ConfirmedPingFailure -Value ([scriptblock]::Create($failureParser));Set-Item function:Test-PinnedJumpConfig -Value ([scriptblock]::Create($jumpParser));Set-Item function:Test-JumpPreflight -Value ([scriptblock]::Create($jumpPreflightParser))
    if($env:COMPUTERNAME -cne 'KVP-S2S-WIN' -or (Get-CimInstance Win32_ComputerSystem).PartOfDomain -or -not (Confirm-SecureBootUEFI) -or @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count){throw 'GUEST_SCOPE_MISMATCH'}
    $config='C:\KVP-IPSEC-S2S-LAB\lan-ssh-config';if(-not (Test-Path -LiteralPath $config -PathType Leaf)){throw 'PINNED_SSH_CONFIG_MISSING'}
    $ssh=(Get-Command ssh.exe -ErrorAction Stop).Source
    $saved=$ErrorActionPreference;$ErrorActionPreference='Continue'
    try{$jump=@(& $ssh -G -F $config ipsec-peer 2>&1);$jumpExit=$LASTEXITCODE}finally{$ErrorActionPreference=$saved}
    if(-not (Test-JumpPreflight $jumpExit @($jump|ForEach-Object {$_.ToString()}))){throw 'JUMPHOST_PINNING_UNCONFIRMED'}
    function Run-Ssh([string]$target,[string]$command){$saved=$ErrorActionPreference;$ErrorActionPreference='Continue';try{$lines=@(& $ssh -F $config -o BatchMode=yes -o StrictHostKeyChecking=yes -o GlobalKnownHostsFile=none -o UserKnownHostsFile=C:/KVP-IPSEC-S2S-LAB/lan-known-hosts -o ConnectTimeout=8 -o ServerAliveInterval=5 -o ServerAliveCountMax=2 $target $command 2>&1);$code=$LASTEXITCODE}finally{$ErrorActionPreference=$saved};[pscustomobject]@{exitCode=$code;lines=@($lines|ForEach-Object {$_.ToString()})}}
    function Sa-Observation {$raw=Run-Ssh 'ipsec-peer' 'LC_ALL=C timeout 15 sudo -n swanctl --list-sas --ike kvp-lab-peer';if($raw.exitCode -ne 0){return [pscustomobject]@{state='unavailable';reason='peer_swanctl_failed';exitCode=$raw.exitCode}};Read-LabSa $raw.lines}
    function Clock-Observation {
        $before=[DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds();$reading=Run-Ssh 'ipsec-peer' 'LC_ALL=C date +%s%3N';$after=[DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
        [long]$peerMs=0;$valid=$reading.exitCode -eq 0 -and @($reading.lines).Count -eq 1 -and $reading.lines[0] -match '^[0-9]{13}$' -and [long]::TryParse($reading.lines[0],[ref]$peerMs)
        $low=if($valid){$peerMs-$after}else{$null};$high=if($valid){$peerMs-$before}else{$null}
        [pscustomobject]@{valid=($valid -and ($after-$before) -le 2000 -and $low -ge -2000 -and $high -le 2000);roundTripMs=($after-$before);offsetLowerMs=$low;offsetUpperMs=$high}
    }
    function Get-ManagementEvidence {
        $service=Get-CimInstance Win32_Service -Filter "Name='KermariaVpnServerManagement'"
        if($null -eq $service -or $service.State -cne 'Running' -or $service.ProcessId -eq 0){throw 'MANAGEMENT_SERVICE_UNAVAILABLE'}
        $process=Get-CimInstance Win32_Process -Filter ("ProcessId="+[int]$service.ProcessId)
        if($null -eq $process -or $null -eq $process.CreationDate -or [string]::IsNullOrWhiteSpace($process.ExecutablePath) -or [IO.Path]::GetFileName($process.ExecutablePath) -ine 'Kermaria.ControlApi.exe'){throw 'MANAGEMENT_PROCESS_UNAVAILABLE'}
        $path=$process.ExecutablePath;$signature=Get-AuthenticodeSignature -LiteralPath $path;$digest=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
        $listeners=@(Get-NetTCPConnection -LocalPort 19149 -State Listen -ErrorAction Stop|ForEach-Object {[pscustomobject]@{address=$_.LocalAddress;port=[int]$_.LocalPort;pid=[int]$_.OwningProcess}})
        $afterService=Get-CimInstance Win32_Service -Filter "Name='KermariaVpnServerManagement'";$afterProcess=Get-CimInstance Win32_Process -Filter ("ProcessId="+[int]$service.ProcessId)
        if($null -eq $afterService -or $null -eq $afterProcess -or $null -eq $afterProcess.CreationDate -or $null -eq $signature.SignerCertificate){throw 'MANAGEMENT_PROCESS_CHANGED'}
        $e=[pscustomobject]@{serviceName=$service.Name;serviceState=$service.State;servicePid=[int]$service.ProcessId;processPid=[int]$process.ProcessId;processCreation=([datetime]$process.CreationDate).ToUniversalTime().ToString('o');processCreationAfter=([datetime]$afterProcess.CreationDate).ToUniversalTime().ToString('o');processPath=$path;processPathAfter=$afterProcess.ExecutablePath;servicePidAfter=[int]$afterService.ProcessId;serviceStateAfter=$afterService.State;sha256=$digest;signature=$signature.Status.ToString();signer=$signature.SignerCertificate.Thumbprint;listeners=$listeners}
        if(-not (Test-ManagementIdentity $e $managementHash $managementSigner)){throw 'MANAGEMENT_IDENTITY_UNCONFIRMED'}
        return $e
    }
    $managementBefore=Get-ManagementEvidence
    $origin='http://127.0.0.1:19149';$headers=@{Origin=$origin};$body=@{username=$credential.UserName;password=$credential.GetNetworkCredential().Password}|ConvertTo-Json -Compress
    try{$login=Invoke-RestMethod -Uri "$origin/api/v1/admin/login" -Method Post -Headers $headers -ContentType 'application/json' -Body $body -SessionVariable labSession -TimeoutSec 10}finally{$body=$null}
    if(-not $login.authenticated){throw 'ADMIN_LOGIN_FAILED'}
    try{
        $begin=[datetime]::UtcNow.ToString('o');$clockBefore=Clock-Observation;$before=Sa-Observation;$tests=@()
        foreach($test in @(@{target='ipsec-lan-a';remote='10.245.32.2';gateway='10.245.31.1';source='10.245.31.2'},@{target='ipsec-lan-b';remote='10.245.31.2';gateway='10.245.32.1';source='10.245.32.2'})){
            $route=Run-Ssh $test.target ("LC_ALL=C ip -j -4 route get "+$test.remote)
            $routeOk=$false;$observed=$null
            if($route.exitCode -eq 0){try{$parsed=ConvertFrom-Json -InputObject ($route.lines -join "`n");$rows=@($parsed);if($rows.Count -eq 1){$observed=$rows[0];$routeOk=($observed.dst -ceq $test.remote -and $observed.gateway -ceq $test.gateway -and $observed.prefsrc -ceq $test.source)}}catch{}}
            $routeFailure=$route.exitCode -eq 0 -and $null -ne $observed -and $observed.dst -and $observed.gateway -and $observed.prefsrc -and -not $routeOk
            if($routeFailure){[pscustomobject]@{kind='observed_failure';reason='route_mismatch';target=$test.target}}
            $ping=Run-Ssh $test.target ("LC_ALL=C ping -n -c 3 -W 2 "+$test.remote)
            $pingOk=$ping.exitCode -eq 0 -and (($ping.lines -join "`n") -match '(?m)^3 packets transmitted, 3 (?:packets )?received, 0% packet loss')
            $pingFailure=Test-ConfirmedPingFailure $ping
            if($pingFailure){[pscustomobject]@{kind='observed_failure';reason='ping_loss';target=$test.target}}
            $tests+=@([pscustomobject]@{target=$test.target;destination=$test.remote;routeExit=$route.exitCode;routeConfirmed=$routeOk;route=$observed;pingExit=$ping.exitCode;pingConfirmed=$pingOk;confirmedFailure=($routeFailure -or $pingFailure);pingOutput=$ping.lines})
        }
        $after=Sa-Observation;$clockAfter=Clock-Observation
        $runtimeState='unavailable';$runtimeRead='failed'
        try{
            $runtime=Invoke-RestMethod -Uri "$origin/api/v1/site-to-site/runtime?organizationId=ipsec-lab" -Headers $headers -WebSession $labSession -TimeoutSec 20
            $tunnels=@($runtime.tunnels|Where-Object {$_.tunnelId -ceq 'ipsec-lab-port-tunnel' -and $_.configurationSha256 -ceq '954f7fbb113feee850a3df1763dcda741b2260a362ff846a0f0d4147431a4e0e'})
            if($runtime.available -eq $true -and $tunnels.Count -eq 1){$runtimeState=$tunnels[0].state;$runtimeRead='observed'}
        }catch{}
        $managementAfter=Get-ManagementEvidence
        if(-not (Test-SameManagementIdentity $managementBefore $managementAfter)){throw 'MANAGEMENT_PROCESS_CHANGED'}
        $judgement=Get-LabTrafficVerdict $tests $before $after $runtimeState
        [pscustomobject]@{scope='LAN_AND_SA_ONLY';verdict=$judgement.verdict;tunnelId='ipsec-lab-port-tunnel';configurationSha256='954f7fbb113feee850a3df1763dcda741b2260a362ff846a0f0d4147431a4e0e';startUtc=$begin;endUtc=[datetime]::UtcNow.ToString('o');tests=$tests;peerBefore=$before;peerAfter=$after;peerClockBefore=$clockBefore;peerClockAfter=$clockAfter;counterGrowthBothDirections=$judgement.counterGrowthBothDirections;windowsRuntimeState=$runtimeState;windowsRuntimeRead=$runtimeRead;managementBefore=$managementBefore;managementAfter=$managementAfter;captureVerified=$false;limits='A separate bounded WAN capture is required to observe ESP.'}
    }finally{try{Invoke-RestMethod -Uri "$origin/api/v1/admin/logout" -Method Post -Headers $headers -WebSession $labSession -TimeoutSec 10|Out-Null}catch{}}
} | ForEach-Object {[void]$remoteEvents.Add($_)}
} catch { $guestTransportFailed=$true }
$result=Resolve-LabGuestEvents ($remoteEvents.ToArray()) $guestTransportFailed
$json=$result|ConvertTo-Json -Depth 12
$stream=[IO.File]::Open($out,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read);try{$bytes=[Text.UTF8Encoding]::new($false).GetBytes($json);$stream.Write($bytes,0,$bytes.Length);$stream.Flush($true)}finally{$stream.Dispose()}
if($result.verdict -cne 'PASS_LAN_AND_SA'){throw ('LAN_TRAFFIC_'+$result.verdict)}
