[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
$source=Join-Path $PSScriptRoot 'Test-IpsecLanTraffic-CpuV2.ps1'
$tokens=$null;$errors=$null;$ast=[System.Management.Automation.Language.Parser]::ParseFile($source,[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'SCRIPT_PARSE_FAILED'}
foreach($name in @('Test-ManagementIdentity','Test-SameManagementIdentity','Test-PinnedJumpConfig','Test-JumpPreflight','Test-ConfirmedPingFailure','Resolve-LabGuestEvents','Get-LabTrafficVerdict')){
    $found=@($ast.FindAll({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$true))
    if($found.Count -ne 1){throw ('FUNCTION_UNAVAILABLE_'+$name)}
    Invoke-Expression $found[0].Extent.Text
}
$hash='a'*64;$signer='b'*40
$e=[ordered]@{serviceName='KermariaVpnServerManagement';serviceState='Running';servicePid=123;processPid=123;processCreation='2026-01-01T00:00:00Z';processCreationAfter='2026-01-01T00:00:00Z';processPath='C:\Fixture\Kermaria.ControlApi.exe';processPathAfter='C:\Fixture\Kermaria.ControlApi.exe';servicePidAfter=123;serviceStateAfter='Running';sha256=$hash;signature='Valid';signer=$signer;listeners=@([pscustomobject]@{address='127.0.0.1';port=19149;pid=123})}
if(-not (Test-ManagementIdentity ([pscustomobject]$e) $hash $signer)){throw 'VALID_IDENTITY_REJECTED'}
foreach($change in @(@{key='serviceState';value='Stopped'},@{key='servicePidAfter';value=124},@{key='processCreationAfter';value='2026-01-02T00:00:00Z'},@{key='sha256';value=('c'*64)},@{key='signer';value=('d'*40)},@{key='signature';value='NotSigned'},@{key='processPathAfter';value='C:\Fixture\other.exe'},@{key='listeners';value=@([pscustomobject]@{address='127.0.0.1';port=19149;pid=124})},@{key='listeners';value=@()})){
    $bad=@{};foreach($k in $e.Keys){$bad[$k]=$e[$k]};$bad[$change.key]=$change.value
    if(Test-ManagementIdentity ([pscustomobject]$bad) $hash $signer){throw ('IDENTITY_MISMATCH_ACCEPTED_'+$change.key)}
}
if(Test-ManagementIdentity ([pscustomobject]$e) '' $signer){throw 'MISSING_PIN_ACCEPTED'}
$changed=@{};foreach($k in $e.Keys){$changed[$k]=$e[$k]};$changed.processCreation='2026-01-02T00:00:00Z'
if(Test-SameManagementIdentity ([pscustomobject]$e) ([pscustomobject]$changed)){throw 'PID_REUSE_ACCEPTED'}
if(-not (Test-SameManagementIdentity ([pscustomobject]$e) ([pscustomobject]$e))){throw 'IDENTITY_CONTINUITY_REJECTED'}
$jump=@('globalknownhostsfile none','userknownhostsfile C:/KVP-IPSEC-S2S-LAB/lan-known-hosts','stricthostkeychecking true')
if(-not (Test-PinnedJumpConfig $jump)){throw 'VALID_JUMP_REJECTED'}
if(-not (Test-JumpPreflight 0 $jump) -or (Test-JumpPreflight 1 $jump) -or (Test-JumpPreflight 0 @())){throw 'JUMP_PREFLIGHT_FAILED'}
foreach($badJump in @(
    @('globalknownhostsfile C:/other','userknownhostsfile C:/KVP-IPSEC-S2S-LAB/lan-known-hosts','stricthostkeychecking true'),
    @('globalknownhostsfile none','userknownhostsfile C:/other','stricthostkeychecking true'),
    @('globalknownhostsfile none','userknownhostsfile C:/KVP-IPSEC-S2S-LAB/lan-known-hosts','stricthostkeychecking no'),
    @('globalknownhostsfile none','userknownhostsfile C:/KVP-IPSEC-S2S-LAB/lan-known-hosts'),
    @('globalknownhostsfile none','globalknownhostsfile C:/other','userknownhostsfile C:/KVP-IPSEC-S2S-LAB/lan-known-hosts','stricthostkeychecking true')
)){if(Test-PinnedJumpConfig $badJump){throw 'INVALID_JUMP_ACCEPTED'}}
$loss=[pscustomobject]@{exitCode=1;lines=@('3 packets transmitted, 2 received, 33% packet loss')}
if(-not (Test-ConfirmedPingFailure $loss)){throw 'PING_LOSS_NOT_RECOGNIZED'}
$errorPing=[pscustomobject]@{exitCode=1;lines=@('ping: sendmsg: Operation not permitted','3 packets transmitted, 0 received, 100% packet loss')}
if(Test-ConfirmedPingFailure $errorPing){throw 'LOCAL_SEND_FAILURE_MISCLASSIFIED'}
if(Test-ConfirmedPingFailure ([pscustomobject]@{exitCode=255;lines=@()})){throw 'SSH_FAILURE_MISCLASSIFIED'}
$event=[pscustomobject]@{kind='observed_failure';reason='ping_loss';target='fixture'}
if((Resolve-LabGuestEvents @($event) $true).verdict -cne 'FAIL'){throw 'LATER_TRANSPORT_FAILURE_LOST_FAIL'}
if((Resolve-LabGuestEvents @($event,[pscustomobject]@{verdict='BLOCKED'}) $false).verdict -cne 'FAIL'){throw 'LATER_BLOCKED_LOST_FAIL'}
if((Resolve-LabGuestEvents @([pscustomobject]@{verdict='FAIL'},[pscustomobject]@{verdict='BLOCKED'}) $true).verdict -cne 'FAIL'){throw 'TERMINAL_FAILURE_LOST'}
if((Resolve-LabGuestEvents @() $true).verdict -cne 'BLOCKED'){throw 'UNKNOWN_FAILURE_NOT_BLOCKED'}
if((Resolve-LabGuestEvents @([pscustomobject]@{verdict='PASS_LAN_AND_SA'}) $false).verdict -cne 'PASS_LAN_AND_SA'){throw 'COMPLETE_RESULT_REJECTED'}
$incomplete=[pscustomobject]@{routeExit=0;pingExit=1;routeConfirmed=$true;pingConfirmed=$false;confirmedFailure=$true}
$unknown=[pscustomobject]@{state='unavailable'}
if((Get-LabTrafficVerdict @($incomplete) $unknown $unknown 'unavailable').verdict -cne 'FAIL'){throw 'OBSERVED_FAILURE_OVERWRITTEN'}
$plan=& $source | ConvertFrom-Json
if($plan.verdict -cne 'BLOCKED' -or $plan.reason -cne 'management_pin_required'){throw 'MISSING_PIN_NOT_BLOCKED_BEFORE_VM'}
$text=[IO.File]::ReadAllText($source);$identity=$text.IndexOf('$managementBefore=Get-ManagementEvidence');$password=$text.IndexOf('GetNetworkCredential().Password');$post=$text.IndexOf('$managementAfter=Get-ManagementEvidence')
if($identity -lt 0 -or $password -le $identity -or $post -le $password -or $text -notmatch 'Test-SameManagementIdentity \$managementBefore \$managementAfter'){throw 'ATTESTATION_ORDER_INVALID'}
$check=$text.IndexOf('if(-not (Test-JumpPreflight $jumpExit');$direct=$text.IndexOf('function Run-Ssh(')
if($check -lt 0 -or $direct -le $check -or $text -notmatch 'ssh -G -F \$config ipsec-peer' -or $text -notmatch 'StrictHostKeyChecking=yes -o GlobalKnownHostsFile=none -o UserKnownHostsFile=C:/KVP-IPSEC-S2S-LAB/lan-known-hosts'){throw 'JUMP_GUARD_ORDER_INVALID'}
Write-Output 'PASS: identity pins, owner, PID continuity, failures and refusal fixtures; no VM or network'
