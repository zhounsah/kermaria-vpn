[CmdletBinding()]
param()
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
            if($peer -and $line -match '^\s+kvp-lab-net:\s+#([0-9]+),\s+reqid\s+([0-9]+),\s+INSTALLED,\s+TUNNEL(?:-in-UDP)?,\s+ESP:AES_CBC-256/'){$child=$true;$childId=$Matches[1];$reqid=$Matches[2];$childCount++}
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
    $verdict=if(@($Tests).Count -ne 2 -or @($Tests|Where-Object {$_.routeExit -ne 0 -or $_.pingExit -eq 255}).Count -or $Before.state -ceq 'unavailable' -or $After.state -ceq 'unavailable'){'BLOCKED'}elseif($Before.state -ceq 'absent' -or $After.state -ceq 'absent' -or $RuntimeState -ceq 'inactive'){'NO_SA'}elseif(@($Tests|Where-Object {-not $_.routeConfirmed -or -not $_.pingConfirmed}).Count){'FAIL'}elseif($RuntimeState -cne 'established' -or -not $grew){'PARTIAL'}else{'PASS_LAN_AND_SA'}
    [pscustomobject]@{verdict=$verdict;counterGrowthBothDirections=[bool]$grew}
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
try {$result=Invoke-Command -VMId $vm.Id -Credential $guest -ArgumentList $admin,$parser,$verdictParser -ScriptBlock {
    param($credential,$parser,$verdictParser)
    $ErrorActionPreference='Stop';Set-Item -Path function:Read-LabSa -Value ([scriptblock]::Create($parser));Set-Item -Path function:Get-LabTrafficVerdict -Value ([scriptblock]::Create($verdictParser))
    if($env:COMPUTERNAME -cne 'KVP-S2S-WIN' -or (Get-CimInstance Win32_ComputerSystem).PartOfDomain -or -not (Confirm-SecureBootUEFI) -or @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count){throw 'GUEST_SCOPE_MISMATCH'}
    $config='C:\KVP-IPSEC-S2S-LAB\lan-ssh-config';if(-not (Test-Path -LiteralPath $config -PathType Leaf)){throw 'PINNED_SSH_CONFIG_MISSING'}
    $ssh=(Get-Command ssh.exe -ErrorAction Stop).Source
    function Run-Ssh([string]$target,[string]$command){$saved=$ErrorActionPreference;$ErrorActionPreference='Continue';try{$lines=@(& $ssh -F $config -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=8 -o ServerAliveInterval=5 -o ServerAliveCountMax=2 $target $command 2>&1);$code=$LASTEXITCODE}finally{$ErrorActionPreference=$saved};[pscustomobject]@{exitCode=$code;lines=@($lines|ForEach-Object {$_.ToString()})}}
    function Sa-Observation {$raw=Run-Ssh 'ipsec-peer' 'LC_ALL=C timeout 15 sudo -n swanctl --list-sas --ike kvp-lab-peer';if($raw.exitCode -ne 0){return [pscustomobject]@{state='unavailable';reason='peer_swanctl_failed';exitCode=$raw.exitCode}};Read-LabSa $raw.lines}
    function Clock-Observation {
        $before=[DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds();$reading=Run-Ssh 'ipsec-peer' 'LC_ALL=C date +%s%3N';$after=[DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
        [long]$peerMs=0;$valid=$reading.exitCode -eq 0 -and @($reading.lines).Count -eq 1 -and $reading.lines[0] -match '^[0-9]{13}$' -and [long]::TryParse($reading.lines[0],[ref]$peerMs)
        $low=if($valid){$peerMs-$after}else{$null};$high=if($valid){$peerMs-$before}else{$null}
        [pscustomobject]@{valid=($valid -and ($after-$before) -le 2000 -and $low -ge -2000 -and $high -le 2000);roundTripMs=($after-$before);offsetLowerMs=$low;offsetUpperMs=$high}
    }
    $origin='http://127.0.0.1:19149';$headers=@{Origin=$origin};$body=@{username=$credential.UserName;password=$credential.GetNetworkCredential().Password}|ConvertTo-Json -Compress
    try{$login=Invoke-RestMethod -Uri "$origin/api/v1/admin/login" -Method Post -Headers $headers -ContentType 'application/json' -Body $body -SessionVariable labSession -TimeoutSec 10}finally{$body=$null}
    if(-not $login.authenticated){throw 'ADMIN_LOGIN_FAILED'}
    try{
        $begin=[datetime]::UtcNow.ToString('o');$clockBefore=Clock-Observation;$before=Sa-Observation;$tests=@()
        foreach($test in @(@{target='ipsec-lan-a';remote='10.245.32.2';gateway='10.245.31.1';source='10.245.31.2'},@{target='ipsec-lan-b';remote='10.245.31.2';gateway='10.245.32.1';source='10.245.32.2'})){
            $route=Run-Ssh $test.target ("LC_ALL=C ip -j -4 route get "+$test.remote)
            $routeOk=$false;$observed=$null
            if($route.exitCode -eq 0){try{$parsed=ConvertFrom-Json -InputObject ($route.lines -join "`n");$rows=@($parsed);if($rows.Count -eq 1){$observed=$rows[0];$routeOk=($observed.dst -ceq $test.remote -and $observed.gateway -ceq $test.gateway -and $observed.prefsrc -ceq $test.source)}}catch{}}
            $ping=Run-Ssh $test.target ("LC_ALL=C ping -n -c 3 -W 2 "+$test.remote)
            $pingOk=$ping.exitCode -eq 0 -and (($ping.lines -join "`n") -match '(?m)^3 packets transmitted, 3 (?:packets )?received, 0% packet loss')
            $tests+=@([pscustomobject]@{target=$test.target;destination=$test.remote;routeExit=$route.exitCode;routeConfirmed=$routeOk;route=$observed;pingExit=$ping.exitCode;pingConfirmed=$pingOk;pingOutput=$ping.lines})
        }
        $after=Sa-Observation;$clockAfter=Clock-Observation
        $runtimeState='unavailable';$runtimeRead='failed'
        try{
            $runtime=Invoke-RestMethod -Uri "$origin/api/v1/site-to-site/runtime?organizationId=ipsec-lab" -Headers $headers -WebSession $labSession -TimeoutSec 20
            $tunnels=@($runtime.tunnels|Where-Object {$_.tunnelId -ceq 'ipsec-lab-port-tunnel' -and $_.configurationSha256 -ceq '954f7fbb113feee850a3df1763dcda741b2260a362ff846a0f0d4147431a4e0e'})
            if($runtime.available -eq $true -and $tunnels.Count -eq 1){$runtimeState=$tunnels[0].state;$runtimeRead='observed'}
        }catch{}
        $judgement=Get-LabTrafficVerdict $tests $before $after $runtimeState
        [pscustomobject]@{scope='LAN_AND_SA_ONLY';verdict=$judgement.verdict;tunnelId='ipsec-lab-port-tunnel';configurationSha256='954f7fbb113feee850a3df1763dcda741b2260a362ff846a0f0d4147431a4e0e';startUtc=$begin;endUtc=[datetime]::UtcNow.ToString('o');tests=$tests;peerBefore=$before;peerAfter=$after;peerClockBefore=$clockBefore;peerClockAfter=$clockAfter;counterGrowthBothDirections=$judgement.counterGrowthBothDirections;windowsRuntimeState=$runtimeState;windowsRuntimeRead=$runtimeRead;captureVerified=$false;limits='A separate bounded WAN capture is required to observe ESP.'}
    }finally{try{Invoke-RestMethod -Uri "$origin/api/v1/admin/logout" -Method Post -Headers $headers -WebSession $labSession -TimeoutSec 10|Out-Null}catch{}}
}} catch {$result=[pscustomobject]@{scope='LAN_AND_SA_ONLY';verdict='BLOCKED';reason='guest_execution_failed';startUtc=$null;endUtc=[datetime]::UtcNow.ToString('o');captureVerified=$false}}
$json=$result|ConvertTo-Json -Depth 12
$stream=[IO.File]::Open($out,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read);try{$bytes=[Text.UTF8Encoding]::new($false).GetBytes($json);$stream.Write($bytes,0,$bytes.Length);$stream.Flush($true)}finally{$stream.Dispose()}
if($result.verdict -cne 'PASS_LAN_AND_SA'){throw ('LAN_TRAFFIC_'+$result.verdict)}
