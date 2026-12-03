$ErrorActionPreference='Stop'
$repo=(Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
foreach($entry in @(@{path='lab/ipsec-s2s/Test-IpsecLanTraffic-CpuV2.ps1';name='Read-LabSa'},@{path='lab/ipsec-s2s/Test-IpsecLanTraffic-CpuV2.ps1';name='Get-LabTrafficVerdict'},@{path='lab/ipsec-s2s/Read-IpsecWanCapture.ps1';name='Read-LabEsp'},@{path='lab/ipsec-s2s/Read-IpsecWanCapture.ps1';name='Get-LabCaptureEnvelope'},@{path='lab/ipsec-s2s/Read-IpsecWanCapture.ps1';name='Read-LabReceipt'},@{path='lab/ipsec-s2s/Read-IpsecWanCapture.ps1';name='Get-LabEspCorrelation'})){
    $tokens=$null;$errors=$null;$ast=[System.Management.Automation.Language.Parser]::ParseFile((Join-Path $repo $entry.path),[ref]$tokens,[ref]$errors)
    if($errors.Count){throw 'SCRIPT_PARSE_ERROR'}
    $functions=@($ast.FindAll({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $entry.name},$true))
    if($functions.Count -ne 1){throw 'PARSER_FUNCTION_MISSING'}
    Invoke-Expression $functions[0].Extent.Text
}
$sa=@(
 'kvp-lab-peer: #1, ESTABLISHED, IKEv1, fixture',
 '  kvp-lab-net: #2, reqid 9, INSTALLED, TUNNEL-in-UDP, ESP:AES_CBC-256/HMAC_SHA2_256_128/MODP_2048',
 '    in  a1b2c3d4,    100 bytes, 2 packets',
 '    out d4c3b2a1,    200 bytes, 3 packets',
 '    local  10.245.32.0/24',
 '    remote 10.245.31.0/24'
)
$good=Read-LabSa $sa
if($good.state -ne 'observed' -or $good.inSpi -ne 'a1b2c3d4' -or $good.outSpi -ne 'd4c3b2a1' -or $good.inBytes -ne '100' -or $good.outBytes -ne '200'){throw 'VALID_SA_NOT_PARSED'}
foreach($cpu in @('0','7','4294967294','-')){
    $variant=@($sa|ForEach-Object {$_ -replace 'reqid 9, INSTALLED',("reqid 9, cpu $cpu, INSTALLED")})
    $observed=Read-LabSa $variant
    if($observed.state -cne 'observed' -or $observed.reqid -cne '9' -or $observed.inSpi -cne $good.inSpi -or $observed.outSpi -cne $good.outSpi){throw ('VALID_CPU_REJECTED_'+$cpu)}
}
foreach($cpu in @('','-1','+1','01','4294967295','4294967296','99999999999999999999','1, cpu 2','abc')){
    $variant=@($sa|ForEach-Object {$_ -replace 'reqid 9, INSTALLED',("reqid 9, cpu $cpu, INSTALLED")})
    if((Read-LabSa $variant).state -ceq 'observed'){throw ('INVALID_CPU_ACCEPTED_'+$cpu)}
    $combined=@($sa + $variant[1..($variant.Count-1)])
    if((Read-LabSa $combined).state -ceq 'observed'){throw ('AMBIGUOUS_CHILD_ACCEPTED_'+$cpu)}
}
$wrongOrder=@($sa|ForEach-Object {$_ -replace 'reqid 9, INSTALLED','reqid 9, INSTALLED, cpu 1'})
if((Read-LabSa $wrongOrder).state -ceq 'observed'){throw 'WRONG_CPU_POSITION_ACCEPTED'}
if((Read-LabSa @()).state -ne 'absent'){throw 'MISSING_SA_ACCEPTED'}
$bad=@($sa|ForEach-Object {$_ -replace 'AES_CBC-256','NULL'});if((Read-LabSa $bad).state -ne 'mismatch'){throw 'WRONG_CIPHER_ACCEPTED'}
$bad=@($sa|ForEach-Object {$_ -replace '10\.245\.31\.0/24','10.245.33.0/24'});if((Read-LabSa $bad).state -ne 'mismatch'){throw 'WRONG_SELECTOR_ACCEPTED'}
$bad=@($sa|Where-Object {$_ -notmatch '^\s+out\s'});if((Read-LabSa $bad).state -ne 'incomplete'){throw 'MISSING_COUNTER_ACCEPTED'}
$bad=@($sa + $sa[0]);if((Read-LabSa $bad).state -ne 'mismatch'){throw 'DUPLICATE_IKE_ACCEPTED'}
$routes=@([pscustomobject]@{routeExit=0;pingExit=0;routeConfirmed=$true;pingConfirmed=$true},[pscustomobject]@{routeExit=0;pingExit=0;routeConfirmed=$true;pingConfirmed=$true})
$after=Read-LabSa @($sa|ForEach-Object {$_ -replace '100 bytes','101 bytes' -replace '200 bytes','201 bytes'})
if((Get-LabTrafficVerdict $routes $good $after 'established').verdict -ne 'PASS_LAN_AND_SA'){throw 'COMPLETE_PROOF_REFUSED'}
if((Get-LabTrafficVerdict $routes $good $good 'established').verdict -ne 'PARTIAL'){throw 'STATIC_COUNTERS_ACCEPTED'}
if((Get-LabTrafficVerdict $routes (Read-LabSa @()) $after 'established').verdict -ne 'NO_SA'){throw 'ABSENT_SA_NOT_SEPARATED'}
if((Get-LabTrafficVerdict @($routes[0]) $good $after 'established').verdict -ne 'BLOCKED'){throw 'MISSING_DIRECTION_ACCEPTED'}
$failed=@($routes[0],[pscustomobject]@{routeExit=0;pingExit=1;routeConfirmed=$true;pingConfirmed=$false});if((Get-LabTrafficVerdict $failed $good $after 'established').verdict -ne 'FAIL'){throw 'PING_FAILURE_ACCEPTED'}
$headers=@('1796239000.123456 IP 10.245.30.1.55425 > 10.245.30.2.4500: UDP-encap: ESP(spi=0xa1b2c3d4,seq=0x1), length 120',
'1796239001.123456 IP 10.245.30.2.4500 > 10.245.30.1.55425: UDP-encap: ESP(spi=0xd4c3b2a1,seq=0x2), length 120',
'1796239002.123456 IP 10.245.30.1.55424 > 10.245.30.2.500: isakmp: phase 1 I ident')
$observed=@(Read-LabEsp $headers)
if($observed.Count -ne 2 -or $observed[0].spi -ne 'a1b2c3d4' -or $observed[1].spi -ne 'd4c3b2a1'){throw 'ESP_HEADER_CLASSIFICATION_FAILED'}
$start=[pscustomobject]@{computer='KVP-S2S-WIN';peer='kvp-ipsec-peer';exitCode=0;maxSeconds=120;maxPackets=1000;output=@('CAPTURE_STARTED');utc=[DateTimeOffset]::FromUnixTimeSeconds(1796238990).ToString('o')}
$traffic=[pscustomobject]@{scope='LAN_AND_SA_ONLY';tunnelId='ipsec-lab-port-tunnel';configurationSha256='954f7fbb113feee850a3df1763dcda741b2260a362ff846a0f0d4147431a4e0e';verdict='PASS_LAN_AND_SA';counterGrowthBothDirections=$true;peerBefore=$good;peerAfter=$after;peerClockBefore=[pscustomobject]@{valid=$true};peerClockAfter=[pscustomobject]@{valid=$true};startUtc=[DateTimeOffset]::FromUnixTimeSeconds(1796239000).ToString('o');endUtc=[DateTimeOffset]::FromUnixTimeSeconds(1796239003).ToString('o')}
$correlated=Get-LabEspCorrelation $observed $traffic $start
if(-not $correlated.trafficUsable -or $correlated.forward -ne 1 -or $correlated.reverse -ne 1){throw 'VALID_ESP_CORRELATION_FAILED'}
$traffic.peerBefore.inSpi='eeeeeeee';$wrong=Get-LabEspCorrelation $observed $traffic $start;if($wrong.trafficUsable -or $wrong.forward -ne 0){throw 'DIFFERENT_SPI_ACCEPTED'};$traffic.peerBefore.inSpi='a1b2c3d4'
$traffic.startUtc=[DateTimeOffset]::FromUnixTimeSeconds(1796238990).ToString('o');$traffic.endUtc=[DateTimeOffset]::FromUnixTimeSeconds(1796238991).ToString('o');$outside=Get-LabEspCorrelation $observed $traffic $start;if($outside.forward -ne 0 -or $outside.reverse -ne 0){throw 'OUTSIDE_WINDOW_ACCEPTED'}
$missing=Get-LabEspCorrelation $observed $traffic $null;if($missing.trafficUsable -or $missing.captureStartConfirmed){throw 'MISSING_START_ACCEPTED'}
$traffic.peerClockBefore.valid=$false;$badClock=Get-LabEspCorrelation $observed $traffic $start;if($badClock.trafficUsable){throw 'UNCHECKED_CLOCK_ACCEPTED'}
$hash='a'*64;$envelope=@('__COUNT=2','__SIZE=200',"__HASH_BEFORE=$hash",$headers[0],$headers[1],"__HASH_AFTER=$hash")
if(-not (Get-LabCaptureEnvelope $envelope 0).complete){throw 'VALID_CAPTURE_REFUSED'}
$bad=@($envelope|ForEach-Object {$_ -replace '^__COUNT=2$','__COUNT=3'});if((Get-LabCaptureEnvelope $bad 0).complete){throw 'TRUNCATED_CAPTURE_ACCEPTED'}
$bad=@($envelope|ForEach-Object {$_ -replace '^__HASH_AFTER=a+$',('__HASH_AFTER='+('b'*64))});if((Get-LabCaptureEnvelope $bad 0).complete){throw 'CHANGED_CAPTURE_ACCEPTED'}
$bad=@($envelope+'tcpdump: truncated dump file');if((Get-LabCaptureEnvelope $bad 0).complete){throw 'DECODER_ERROR_ACCEPTED'}
if((Get-LabCaptureEnvelope $envelope 1).complete){throw 'FAILED_DECODER_ACCEPTED'}
$receipt=Join-Path $env:TEMP ('kvp-json-fixture-'+[guid]::NewGuid().ToString('N')+'.json')
$created=$false;try{$f=[IO.File]::Open($receipt,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None);$created=$true;try{$b=[byte[]](0xef,0xbb,0xbf)+[Text.Encoding]::UTF8.GetBytes('{"scope":"fixture"}');$f.Write($b,0,$b.Length)}finally{$f.Dispose()};$r=Read-LabReceipt $receipt;if($r.data.scope -ne 'fixture' -or $r.hash.Length -ne 64){throw 'RECEIPT_SNAPSHOT_FAILED'}}finally{if($created){Remove-Item -LiteralPath $receipt}}
$reference=[IO.File]::ReadAllText((Join-Path $repo 'lab/ipsec-s2s/Test-IpsecLanBaseline.ps1'));$candidate=[IO.File]::ReadAllText((Join-Path $repo 'lab/ipsec-s2s/Test-IpsecLanTraffic-CpuV2.ps1'))
$ids=@([regex]::Matches($reference,"id='([0-9a-f-]{36})'")|ForEach-Object {$_.Groups[1].Value});if($ids.Count -ne 2 -or @($ids|Where-Object {$candidate -notlike "*$_*"}).Count){throw 'CLIENT_GUID_MISMATCH'}
Write-Output 'PASS: original parser, verdict, correlation, evidence and GUID fixtures plus CPU variants; scripts and VM were not invoked'
