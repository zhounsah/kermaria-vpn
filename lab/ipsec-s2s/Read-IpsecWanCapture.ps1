[CmdletBinding()]
param()
$ErrorActionPreference='Stop'

# Only decoded packet headers are considered; no payload, secret or key output.
function Read-LabEsp([string[]]$Lines) {
    $result=@()
    foreach($line in $Lines){
        if($line -match '^([0-9]+(?:\.[0-9]+)?)\s+IP\s+(10\.245\.30\.[12])(?:\.([0-9]+))?\s+>\s+(10\.245\.30\.[12])(?:\.([0-9]+))?:\s+.*\bESP\(spi=0x([0-9a-fA-F]{8})\b'){
            if($Matches[2] -eq $Matches[4]){continue}
            [decimal]$epoch=0;if(-not [decimal]::TryParse($Matches[1],[Globalization.NumberStyles]::AllowDecimalPoint,[Globalization.CultureInfo]::InvariantCulture,[ref]$epoch)){continue}
            $result+=@([pscustomobject]@{epoch=$epoch;source=$Matches[2];destination=$Matches[4];sourcePort=$Matches[3];destinationPort=$Matches[5];spi=$Matches[6].ToLowerInvariant()})
        }
    }
    return $result
}

function Read-LabReceipt([string]$Path) {
    if(-not (Test-Path -LiteralPath $Path -PathType Leaf)){return $null}
    $stream=[IO.File]::Open($Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try{
        if($stream.Length -lt 1 -or $stream.Length -gt 1048576){throw 'RECEIPT_SIZE_INVALID'}
        $bytes=New-Object byte[] ([int]$stream.Length);$offset=0
        while($offset -lt $bytes.Length){$n=$stream.Read($bytes,$offset,$bytes.Length-$offset);if($n -eq 0){throw 'RECEIPT_TRUNCATED'};$offset+=$n}
        $sha=[Security.Cryptography.SHA256]::Create();try{$hash=([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-','')}finally{$sha.Dispose()}
        $text=[Text.UTF8Encoding]::new($false,$true).GetString($bytes).TrimStart([char]0xFEFF)
        [pscustomobject]@{hash=$hash;data=(ConvertFrom-Json -InputObject $text)}
    }finally{$stream.Dispose()}
}

function Get-LabCaptureEnvelope([string[]]$Rows,[int]$ExitCode) {
    $countRows=@($Rows|Where-Object {$_ -match '^__COUNT=[0-9]+$'});$sizeRows=@($Rows|Where-Object {$_ -match '^__SIZE=[0-9]+$'});$hashBefore=@($Rows|Where-Object {$_ -match '^__HASH_BEFORE=[0-9a-f]{64}$'});$hashAfter=@($Rows|Where-Object {$_ -match '^__HASH_AFTER=[0-9a-f]{64}$'})
    $complete=$ExitCode -eq 0 -and $countRows.Count -eq 1 -and $sizeRows.Count -eq 1 -and $hashBefore.Count -eq 1 -and $hashAfter.Count -eq 1
    $count=-1;$size=-1;$hash=$null
    if($complete){
        [int]$parsedCount=0;[long]$parsedSize=0
        if(-not [int]::TryParse($countRows[0].Substring(8),[ref]$parsedCount) -or -not [long]::TryParse($sizeRows[0].Substring(7),[ref]$parsedSize)){$complete=$false}
        else{$count=$parsedCount;$size=$parsedSize;$hash=$hashBefore[0].Substring(14);if($hash -cne $hashAfter[0].Substring(13) -or $count -gt 1000 -or $size -lt 24 -or $size -gt 1048576){$complete=$false}}
    }
    $packetLines=@($Rows|Where-Object {$_ -match '^[0-9]+(?:\.[0-9]+)?\s+IP\s+'})
    $unexpected=@($Rows|Where-Object {$_ -notmatch '^__(?:COUNT|SIZE)=[0-9]+$' -and $_ -notmatch '^__HASH_(?:BEFORE|AFTER)=[0-9a-f]{64}$' -and $_ -notmatch '^(?:tcpdump: )?reading from file .*, link-type ' -and $_ -notmatch '^[0-9]+(?:\.[0-9]+)?\s+IP\s+'})
    if($complete -and ($packetLines.Count -ne $count -or $unexpected.Count -ne 0 -or @($packetLines|Where-Object {$_ -match '(?i)truncated|malformed|bad length'}).Count -ne 0)){$complete=$false}
    [pscustomobject]@{complete=$complete;count=$count;size=$size;hash=$hash;packetLines=$packetLines}
}

function Get-LabEspCorrelation($Esp,$Traffic,$StartReceipt) {
    $matching=@();$trafficUsable=$false;$captureStartConfirmed=$false
    if($null -ne $StartReceipt -and $StartReceipt.computer -ceq 'KVP-S2S-WIN' -and $StartReceipt.peer -ceq 'kvp-ipsec-peer' -and $StartReceipt.exitCode -eq 0 -and $StartReceipt.maxSeconds -eq 120 -and $StartReceipt.maxPackets -eq 1000 -and @($StartReceipt.output|Where-Object {$_ -ceq 'CAPTURE_STARTED'}).Count -eq 1){$captureStartConfirmed=$true}
    if($captureStartConfirmed -and $null -ne $Traffic -and $Traffic.scope -ceq 'LAN_AND_SA_ONLY' -and $Traffic.tunnelId -ceq 'ipsec-lab-port-tunnel' -and $Traffic.configurationSha256 -ceq '954f7fbb113feee850a3df1763dcda741b2260a362ff846a0f0d4147431a4e0e' -and $Traffic.verdict -ceq 'PASS_LAN_AND_SA' -and $Traffic.counterGrowthBothDirections -eq $true -and $Traffic.peerClockBefore.valid -eq $true -and $Traffic.peerClockAfter.valid -eq $true -and $Traffic.peerBefore.state -ceq 'observed' -and $Traffic.peerAfter.state -ceq 'observed'){
        try{
            $captureStart=[DateTimeOffset]::Parse($StartReceipt.utc).ToUnixTimeMilliseconds();$start=[DateTimeOffset]::Parse($Traffic.startUtc).ToUnixTimeMilliseconds();$end=[DateTimeOffset]::Parse($Traffic.endUtc).ToUnixTimeMilliseconds()
            if($end -ge $start -and $start -ge $captureStart -and $end -le ($captureStart+120000) -and $Traffic.peerBefore.inSpi -match '^[a-f0-9]{8}$' -and $Traffic.peerBefore.outSpi -match '^[a-f0-9]{8}$' -and $Traffic.peerBefore.inSpi -ceq $Traffic.peerAfter.inSpi -and $Traffic.peerBefore.outSpi -ceq $Traffic.peerAfter.outSpi){
                $trafficUsable=$true;$matching=@($Esp|Where-Object {($_.epoch*1000) -ge ($start-2000) -and ($_.epoch*1000) -le ($end+2000) -and (($_.source -ceq '10.245.30.1' -and $_.destination -ceq '10.245.30.2' -and $_.spi -ceq $Traffic.peerBefore.inSpi) -or ($_.source -ceq '10.245.30.2' -and $_.destination -ceq '10.245.30.1' -and $_.spi -ceq $Traffic.peerBefore.outSpi))})
            }
        }catch{$trafficUsable=$false}
    }
    [pscustomobject]@{captureStartConfirmed=$captureStartConfirmed;trafficUsable=$trafficUsable;matching=$matching;forward=@($matching|Where-Object {$_.source -ceq '10.245.30.1'}).Count;reverse=@($matching|Where-Object {$_.source -ceq '10.245.30.2'}).Count}
}

if($env:COMPUTERNAME -cne 'KERMARIA-SRV-01'){throw 'WRONG_HYPERV_HOST'}
$root='F:\KermariaVPN\VM\IPSEC-S2S-20261202';$out=Join-Path $root 'wan-capture-observation-01.json';$trafficPath=Join-Path $root 'lan-traffic-ipsec-01.json';$startPath=Join-Path $root 'wan-capture-start-01.json'
if(Test-Path -LiteralPath $out){throw 'RECEIPT_EXISTS'}
$trafficSnapshot=Read-LabReceipt $trafficPath;$startSnapshot=Read-LabReceipt $startPath
$traffic=if($null -ne $trafficSnapshot){$trafficSnapshot.data}else{$null};$trafficHash=if($null -ne $trafficSnapshot){$trafficSnapshot.hash}else{$null}
$startReceipt=if($null -ne $startSnapshot){$startSnapshot.data}else{$null};$startHash=if($null -ne $startSnapshot){$startSnapshot.hash}else{$null}
$vm=Get-VM -Id '85e509cf-fc64-42de-92bd-f7aa3da20516';$peer=Get-VM -Id 'decccc50-034d-4743-a326-43788b270638'
if($vm.Name -cne 'KVP-IPSEC-S2S-WINDOWS' -or $peer.Name -cne 'KVP-IPSEC-S2S-LINUX' -or $vm.State -ne 'Running' -or $peer.State -ne 'Running'){throw 'VM_SCOPE_MISMATCH'}
foreach($check in @(@{vm=$vm;switches=@('KVP-IPSEC-S2S-WAN','KVP-IPSEC-S2S-LAN-A')},@{vm=$peer;switches=@('KVP-IPSEC-S2S-WAN','KVP-IPSEC-S2S-LAN-B')})){
    $adapters=@(Get-VMNetworkAdapter -VM $check.vm)
    if($adapters.Count -ne 2 -or @($adapters|Where-Object {$_.SwitchName -notin $check.switches -or (Get-VMSwitch -Id $_.SwitchId).SwitchType -ne 'Private'}).Count -or @($adapters.SwitchName|Sort-Object -Unique).Count -ne 2){throw 'NETWORK_SCOPE_MISMATCH'}
}
$vault=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KermariaQualification-IPsec-S2S';$guest=Import-Clixml -LiteralPath (Join-Path $vault 'Server.cred.xml')
try {$guestResult=Invoke-Command -VMId $vm.Id -Credential $guest -ScriptBlock {
    $ErrorActionPreference='Stop'
    if($env:COMPUTERNAME -cne 'KVP-S2S-WIN' -or (Get-CimInstance Win32_ComputerSystem).PartOfDomain -or -not (Confirm-SecureBootUEFI) -or @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count){throw 'GUEST_SCOPE_MISMATCH'}
    $config='C:\KVP-IPSEC-S2S-LAB\lan-ssh-config';if(-not (Test-Path -LiteralPath $config -PathType Leaf)){throw 'PINNED_SSH_CONFIG_MISSING'}
    $ssh=(Get-Command ssh.exe -ErrorAction Stop).Source
    $command=@'
set -eu; export LC_ALL=C; d=/var/tmp/kvp-ipsec-s2s-capture-01; p="$d/wan.pcap"; test -d "$d"; test ! -L "$d"; test -f "$p"; test ! -L "$p"; test -s "$p"; test -f "$d/pid"; pid=$(cat "$d/pid"); case "$pid" in ""|*[!0-9]*) exit 91;; esac; if kill -0 "$pid" 2>/dev/null; then exit 92; fi; size=$(stat -c %s "$p"); test "$size" -le 1048576; count=$(sed -n "s/^\([0-9][0-9]*\) packets\{0,1\} captured$/\1/p" "$d/tcpdump.log" | tail -n 1); case "$count" in ""|*[!0-9]*) exit 93;; esac; test "$count" -le 1000; printf "__COUNT=%s\n__SIZE=%s\n" "$count" "$size"; printf "__HASH_BEFORE="; sha256sum "$p" | cut -d " " -f 1; timeout 30 tcpdump -nn -tt -r "$p" -c 1001 2>&1; printf "__HASH_AFTER="; sha256sum "$p" | cut -d " " -f 1 # trailing CR is harmless inside this comment
'@
    $saved=$ErrorActionPreference;$savedEncoding=$OutputEncoding;$ErrorActionPreference='Continue';$OutputEncoding=[Text.Encoding]::ASCII
    try{$lines=@($command | & $ssh -F $config -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=8 -o ServerAliveInterval=5 -o ServerAliveCountMax=2 ipsec-peer 'sudo -n sh -s' 2>&1);$code=$LASTEXITCODE}finally{$ErrorActionPreference=$saved;$OutputEncoding=$savedEncoding}
    [pscustomobject]@{computer=$env:COMPUTERNAME;exitCode=$code;lines=@($lines|ForEach-Object {$_.ToString()});utc=[datetime]::UtcNow.ToString('o')}
}} catch {$guestResult=[pscustomobject]@{exitCode=-1;lines=@();utc=[datetime]::UtcNow.ToString('o')}}
$envelope=Get-LabCaptureEnvelope @($guestResult.lines) $guestResult.exitCode
$complete=$envelope.complete;$count=$envelope.count;$size=$envelope.size;$hash=$envelope.hash;$packetLines=@($envelope.packetLines)
$esp=@(Read-LabEsp $packetLines);$correlation=Get-LabEspCorrelation $esp $traffic $startReceipt
$matching=@($correlation.matching);$trafficUsable=$correlation.trafficUsable;$captureStartConfirmed=$correlation.captureStartConfirmed;$forward=$correlation.forward;$reverse=$correlation.reverse
$verdict=if(-not $complete){'BLOCKED'}elseif(-not $trafficUsable){'PARTIAL'}elseif($forward -eq 0 -or $reverse -eq 0){'NO_MATCHING_ESP'}else{'PASS_ESP_HEADERS_CORRELATED'}
$result=[pscustomobject]@{scope='BOUNDED_WAN_CAPTURE_HEADERS_ONLY';verdict=$verdict;utc=[datetime]::UtcNow.ToString('o');capturePath='/var/tmp/kvp-ipsec-s2s-capture-01/wan.pcap';captureComplete=$complete;capturePackets=$count;sizeBytes=$size;sha256=$hash;peerSshExit=$guestResult.exitCode;captureStartConfirmed=$captureStartConfirmed;captureStartReceiptSha256=$startHash;trafficReceiptUsable=$trafficUsable;trafficReceiptSha256=$trafficHash;espMatchingWindowsToLinux=$forward;espMatchingLinuxToWindows=$reverse;matchingEsp=$matching;limits='Header correlation uses a 2s clock tolerance and does not prove that individual ping packets used ESP, that all LAN packets were encrypted, or that the WAN filter captured every protocol.'}
$json=$result|ConvertTo-Json -Depth 10;$stream=[IO.File]::Open($out,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read);try{$bytes=[Text.UTF8Encoding]::new($false).GetBytes($json);$stream.Write($bytes,0,$bytes.Length);$stream.Flush($true)}finally{$stream.Dispose()}
if($verdict -cne 'PASS_ESP_HEADERS_CORRELATED'){throw ('WAN_CAPTURE_'+$verdict)}
