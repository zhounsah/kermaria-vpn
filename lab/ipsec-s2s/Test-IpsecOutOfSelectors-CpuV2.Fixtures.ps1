[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
$source=Join-Path $PSScriptRoot 'Test-IpsecOutOfSelectors-CpuV2.ps1'
$tokens=$null;$errors=$null;$ast=[System.Management.Automation.Language.Parser]::ParseFile($source,[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'SCRIPT_PARSE_FAILED'}
foreach($name in @('Get-OutOfSelectorsVerdict','Get-IcmpCaptureFacts','Test-IcmpRequest','Get-ProbeFacts','Test-PinnedJumpConfig','Test-ManagementIdentity','Get-ObservedFailureVerdict','Test-SameManagementIdentity')){
    $found=@($ast.FindAll({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$true))
    if($found.Count -ne 1){throw 'FIXTURE_FUNCTION_MISSING'}
    Invoke-Expression $found[0].Extent.Text
}
$base=@{attempted=$true;scopeConfirmed=$true;captureComplete=$true;routeConfirmed=$true;saConfirmed=$true;runtimeConfirmed=$true;probeSent=$true;negativeProbeAnswered=$false;controlBefore=$true;controlAfter=$true;senderWitnessBefore=$true;senderWitnessAfter=$true;negativeAtReceiver=$false;clearNegativeOnWan=$false;dropCounterConfirmed=$true;cleanupConfirmed=$true}
function Verdict($changes){$copy=@{};foreach($k in $base.Keys){$copy[$k]=$base[$k]};foreach($k in $changes.Keys){$copy[$k]=$changes[$k]};Get-OutOfSelectorsVerdict ([pscustomobject]$copy)}
if((Verdict @{attempted=$false}) -cne 'NOT RUN'){throw 'NOT_RUN_MISMATCH'}
if((Verdict @{}) -cne 'PASS'){throw 'COMPLETE_SYNTHETIC_PROOF_REFUSED'}
foreach($field in @('scopeConfirmed','captureComplete','routeConfirmed','saConfirmed','runtimeConfirmed','probeSent','controlBefore','controlAfter','senderWitnessBefore','senderWitnessAfter','cleanupConfirmed')){
    if((Verdict @{$field=$false}) -cne 'BLOCKED'){throw ('MISSING_GUARD_ACCEPTED_'+$field)}
}
if((Verdict @{dropCounterConfirmed=$false}) -cne 'PARTIAL'){throw 'MISSING_DROP_EVIDENCE_ACCEPTED'}
foreach($field in @('negativeProbeAnswered','negativeAtReceiver','clearNegativeOnWan')){
    if((Verdict @{$field=$true;captureComplete=$false}) -cne 'FAIL'){throw ('LEAK_NOT_REPORTED_'+$field)}
}
$packet='1796240000.123456 IP 10.245.32.2 > 10.245.31.2: ICMP echo request, id 45123, seq 1, length 64'
$err=@('tcpdump: verbose output suppressed, use -v[v]...','tcpdump: listening on lan0, link-type EN10MB (Ethernet), snapshot length 262144 bytes','1 packet captured','1 packet received by filter','0 packets dropped by kernel')
if(-not (Get-IcmpCaptureFacts @($packet) $err 124 'lan0').complete){throw 'COMPLETE_CAPTURE_REFUSED'}
if(-not (Test-IcmpRequest @($packet) '10.245.32.2' '10.245.31.2' 45123)){throw 'EXACT_PACKET_NOT_FOUND'}
if(Test-IcmpRequest @($packet) '10.245.32.2' '10.245.31.2' 4512){throw 'PARTIAL_ID_ACCEPTED'}
if(Test-IcmpRequest @($packet) '10.245.30.2' '10.245.31.2' 45123){throw 'WRONG_SOURCE_ACCEPTED'}
if(-not (Get-ProbeFacts 1 @('3 packets transmitted, 0 received, 100% packet loss')).sent){throw 'VALID_PROBE_NOT_RECOGNIZED'}
if(-not (Get-ProbeFacts 1 @('3 packets transmitted, 1 received, 66% packet loss')).answered){throw 'REPLY_WITH_ERROR_EXIT_IGNORED'}
if(-not (Get-ProbeFacts 255 @('64 bytes from 10.245.31.2: icmp_seq=1 ttl=63 time=1.0 ms')).answered){throw 'REPLY_BEFORE_SSH_ERROR_IGNORED'}
if((Get-ProbeFacts 1 @('ping: sendmsg: Operation not permitted','3 packets transmitted, 0 received, 100% packet loss')).sent){throw 'LOCAL_SEND_FAILURE_ACCEPTED'}
if((Get-ProbeFacts 1 @('ping: local error: message too long','3 packets transmitted, 0 received, 100% packet loss')).sent){throw 'UNKNOWN_LOCAL_FAILURE_ACCEPTED'}
$pinned=@('globalknownhostsfile none','userknownhostsfile C:/KVP-IPSEC-S2S-LAB/lan-known-hosts','stricthostkeychecking true')
if(-not (Test-PinnedJumpConfig $pinned)){throw 'PINNED_JUMP_REFUSED'}
if(Test-PinnedJumpConfig @('globalknownhostsfile C:/other','userknownhostsfile C:/KVP-IPSEC-S2S-LAB/lan-known-hosts','stricthostkeychecking true')){throw 'GLOBAL_HOST_KEYS_ACCEPTED'}
if(Test-PinnedJumpConfig @('globalknownhostsfile none','userknownhostsfile C:/other','stricthostkeychecking true')){throw 'FOREIGN_HOST_KEYS_ACCEPTED'}
$hash='a'*64;$signer='b'*40
$management=[ordered]@{serviceName='KermariaVpnServerManagement';serviceState='Running';servicePid=123;processPid=123;processCreation='2026-01-01T00:00:00Z';processCreationAfter='2026-01-01T00:00:00Z';processPath='C:\Fixture\Kermaria.ControlApi.exe';processPathAfter='C:\Fixture\Kermaria.ControlApi.exe';servicePidAfter=123;serviceStateAfter='Running';sha256=$hash;signature='Valid';signer=$signer;listeners=@([pscustomobject]@{address='127.0.0.1';port=19149;pid=123})}
if(-not (Test-ManagementIdentity ([pscustomobject]$management) $hash $signer)){throw 'VALID_MANAGEMENT_IDENTITY_REFUSED'}
foreach($entry in @(@{key='serviceState';value='Stopped'},@{key='servicePidAfter';value=124},@{key='processCreationAfter';value='2026-01-02T00:00:00Z'},@{key='sha256';value=('c'*64)},@{key='signer';value=('d'*40)},@{key='signature';value='NotSigned'},@{key='processPathAfter';value='C:\Fixture\other.exe'},@{key='listeners';value=@([pscustomobject]@{address='127.0.0.1';port=19149;pid=124})},@{key='listeners';value=@()})){
    $altered=@{};foreach($k in $management.Keys){$altered[$k]=$management[$k]};$altered[$entry.key]=$entry.value
    if(Test-ManagementIdentity ([pscustomobject]$altered) $hash $signer){throw ('MANAGEMENT_MISMATCH_ACCEPTED_'+$entry.key)}
}
$before=[pscustomobject]$management;$after=[pscustomobject]$management
if(-not (Test-SameManagementIdentity $before $after)){throw 'SAME_MANAGEMENT_REFUSED'}
$different=@{};foreach($k in $management.Keys){$different[$k]=$management[$k]};$different.processCreation='2026-01-02T00:00:00Z'
if(Test-SameManagementIdentity $before ([pscustomobject]$different)){throw 'PID_REUSE_ACCEPTED'}
if((Get-ObservedFailureVerdict $true) -cne 'FAIL' -or (Get-ObservedFailureVerdict $false) -cne 'BLOCKED'){throw 'LATER_ERROR_LOST_FAILURE'}
$record=@($ast.FindAll({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Record-Failure'},$true))
if($record.Count -ne 1){throw 'FAILURE_RECORDER_MISSING'}
Set-Item function:Record-Failure -Value ([scriptblock]::Create('param([string]$reason)' + $record[0].Body.GetScriptBlock().ToString()))
$captureDir=$null;$failureState=[pscustomobject]@{observed=$false;reasons=[Collections.Generic.List[string]]::new();markerWriteFailed=$false}
$events=[Collections.Generic.List[object]]::new()
try {Record-Failure 'negative_probe_answered' | ForEach-Object {[void]$events.Add($_)};throw 'SIMULATED_LATER_FAILURE'} catch {}
if(-not $failureState.observed -or $failureState.reasons.Count -ne 1 -or (Get-ObservedFailureVerdict $failureState.observed) -cne 'FAIL'){throw 'OBSERVED_FAILURE_WAS_LOST'}
if($events.Count -ne 1 -or $events[0].kind -cne 'observed_failure' -or $events[0].reason -cne 'negative_probe_answered'){throw 'FAILURE_EVENT_NOT_EMITTED'}
foreach($bad in @(
    @('tcpdump: listening on lan0, link-type EN10MB','1 packet captured','1 packet received by filter','1 packet dropped by kernel'),
    @('tcpdump: listening on lan0, link-type EN10MB','2 packets captured','2 packets received by filter','0 packets dropped by kernel'),
    @('tcpdump: listening on lan0, link-type EN10MB','1 packet captured','2 packets received by filter','0 packets dropped by kernel'),
    @('tcpdump: listening on lan0, link-type EN10MB','1 packet captured','1 packet received by filter','0 packets dropped by kernel','tcpdump: read error')
)) {if((Get-IcmpCaptureFacts @($packet) $bad 124 'lan0').complete){throw 'INCOMPLETE_CAPTURE_ACCEPTED'}}
if((Get-IcmpCaptureFacts @($packet) $err 0 'lan0').complete){throw 'EARLY_CAPTURE_EXIT_ACCEPTED'}
if((Get-IcmpCaptureFacts @($packet+' truncated') $err 124 'lan0').complete){throw 'TRUNCATED_PACKET_ACCEPTED'}
$full=@(1..100|ForEach-Object {$packet});$fullErr=@('tcpdump: listening on lan0, link-type EN10MB','100 packets captured','100 packets received by filter','0 packets dropped by kernel')
if((Get-IcmpCaptureFacts $full $fullErr 124 'lan0').complete){throw 'PACKET_LIMIT_CAPTURE_ACCEPTED'}
$lan=Join-Path $PSScriptRoot 'Test-IpsecLanTraffic-CpuV2.ps1';$tokens=$null;$errors=$null;$lanAst=[System.Management.Automation.Language.Parser]::ParseFile($lan,[ref]$tokens,[ref]$errors)
$sa=@($lanAst.FindAll({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Read-LabSa'},$true))
if($errors.Count -or $sa.Count -ne 1){throw 'LAN_PARSER_UNAVAILABLE'}
Set-Item function:Read-LabSa -Value ([scriptblock]::Create('param([string[]]$Lines)' + $sa[0].Body.GetScriptBlock().ToString()))
$saLines=@('kvp-lab-peer: #1, ESTABLISHED, IKEv1, fixture','  kvp-lab-net: #2, reqid 9, INSTALLED, TUNNEL-in-UDP, ESP:AES_CBC-256/HMAC_SHA2_256_128/MODP_2048','    in  a1b2c3d4,    100 bytes, 2 packets','    out d4c3b2a1,    200 bytes, 3 packets','    local  10.245.32.0/24','    remote 10.245.31.0/24')
if((Read-LabSa $saLines).state -cne 'observed'){throw 'REUSED_SA_PARSER_FAILED'}
foreach($cpu in @('0','7','4294967294','-')){
    $variant=@($saLines|ForEach-Object {$_ -replace 'reqid 9, INSTALLED',("reqid 9, cpu $cpu, INSTALLED")})
    if((Read-LabSa $variant).state -cne 'observed'){throw ('REUSED_SA_CPU_REJECTED_'+$cpu)}
}
foreach($cpu in @('-1','01','4294967295','4294967296','1, cpu 2','abc')){
    $variant=@($saLines|ForEach-Object {$_ -replace 'reqid 9, INSTALLED',("reqid 9, cpu $cpu, INSTALLED")})
    if((Read-LabSa $variant).state -ceq 'observed'){throw ('REUSED_SA_INVALID_CPU_ACCEPTED_'+$cpu)}
}
$plan=& $source|ConvertFrom-Json
if($plan.verdict -cne 'NOT RUN'){throw 'DEFAULT_MUST_NOT_ACCESS_VM'}
$sourceText=[IO.File]::ReadAllText($source)
if($sourceText -notmatch [regex]::Escape("'Test-IpsecLanTraffic-CpuV2.ps1'") -or $sourceText -notmatch '\$actual\s+-ine\s+\$LanScriptSha256'){throw 'V2_PARSER_PIN_NOT_ENFORCED'}
if($sourceText -notmatch 'guest_execution_failed_after_observed_failure'){throw 'HOST_FAILURE_PRESERVATION_MISSING'}
$identityIndex=$sourceText.IndexOf('$managementBefore=Get-ManagementEvidence');$passwordIndex=$sourceText.IndexOf('GetNetworkCredential().Password')
if($identityIndex -lt 0 -or $passwordIndex -le $identityIndex){throw 'PASSWORD_PRECEDES_MANAGEMENT_ATTESTATION'}
if($sourceText -match '(?i)New-NetFirewallRule|Set-NetFirewallRule|Remove-NetFirewallRule|\biptables\b|\bnft\b|ip\s+route\s+(add|del|replace)|--clear|/activate|/deactivate'){
    throw 'UNEXPECTED_MUTATION_COMMAND'
}
Write-Output 'PASS: synthetic verdict, capture-completeness, packet identity and reused SA parser fixtures; no VM or network'
