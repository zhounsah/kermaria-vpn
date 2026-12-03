[CmdletBinding()]
param(
    [switch]$Run,
    [ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$LanScriptSha256,
    [ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$ExpectedManagementSha256,
    [ValidatePattern('^[A-Fa-f0-9]{40}$')][string]$ExpectedManagementSignerThumbprint
)
$ErrorActionPreference='Stop'

# PASS is an observation of this single source/destination pair, not proof
# that every selector, firewall rule, packet or bypass path is covered.
function Get-OutOfSelectorsVerdict($Evidence) {
    if ($null -eq $Evidence -or -not $Evidence.attempted) { return 'NOT RUN' }
    if ($Evidence.negativeProbeAnswered -or $Evidence.negativeAtReceiver -or $Evidence.clearNegativeOnWan) { return 'FAIL' }
    if (-not $Evidence.scopeConfirmed -or -not $Evidence.captureComplete -or -not $Evidence.routeConfirmed -or
        -not $Evidence.saConfirmed -or -not $Evidence.runtimeConfirmed -or -not $Evidence.probeSent -or
        -not $Evidence.controlBefore -or -not $Evidence.controlAfter -or -not $Evidence.senderWitnessBefore -or
        -not $Evidence.senderWitnessAfter -or -not $Evidence.cleanupConfirmed) { return 'BLOCKED' }
    if (-not $Evidence.dropCounterConfirmed) { return 'PARTIAL' }
    return 'PASS'
}

function Get-IcmpCaptureFacts([string[]]$Lines,[string[]]$Errors,[int]$ExitCode,[string]$Interface) {
    $result=[ordered]@{complete=$false;packets=@();reason='incomplete'}
    $packets=@($Lines|Where-Object { $_ -match '^\d+\.\d+ IP ' })
    $unexpected=@($Lines|Where-Object { $_ -and $_ -notmatch '^\d+\.\d+ IP ' })
    $joined=$Errors -join "`n"
    $unexpectedErrors=@($Errors|Where-Object { $_ -and $_ -notmatch '^tcpdump: verbose output suppressed' -and $_ -notmatch '^tcpdump: listening on ' -and $_ -notmatch '^\d+ packets? (captured|received by filter|dropped by kernel)\s*$' })
    $captured=[regex]::Matches($joined,'(?m)^(\d+) packets? captured\r?$')
    $received=[regex]::Matches($joined,'(?m)^(\d+) packets? received by filter\r?$')
    $dropped=[regex]::Matches($joined,'(?m)^(\d+) packets? dropped by kernel\r?$')
    $result.packets=$packets
    if ($ExitCode -ne 124 -or $joined -notmatch ("listening on " + [regex]::Escape($Interface) + "(?:,|\s)") -or
        $captured.Count -ne 1 -or $received.Count -ne 1 -or $dropped.Count -ne 1 -or $unexpected.Count -ne 0 -or $unexpectedErrors.Count -ne 0) { return [pscustomobject]$result }
    [int]$count=0;[int]$seen=0;[int]$loss=0
    if (-not [int]::TryParse($captured[0].Groups[1].Value,[ref]$count) -or
        -not [int]::TryParse($received[0].Groups[1].Value,[ref]$seen) -or
        -not [int]::TryParse($dropped[0].Groups[1].Value,[ref]$loss) -or
        $loss -ne 0 -or $count -ge 100 -or $count -ne $seen -or $count -ne $packets.Count -or
        @($packets|Where-Object { $_ -match '(?i)truncated|malformed|bad length' }).Count) { return [pscustomobject]$result }
    $result.complete=$true;$result.reason='complete'
    return [pscustomobject]$result
}

function Test-IcmpRequest([string[]]$Lines,[string]$Source,[string]$Destination,[int]$Id) {
    $pattern='^\d+\.\d+ IP '+[regex]::Escape($Source)+' > '+[regex]::Escape($Destination)+': ICMP echo request, id '+$Id+'(?:,|\s)'
    return @($Lines|Where-Object { $_ -match $pattern }).Count -gt 0
}

function Get-ProbeFacts([int]$ExitCode,[string[]]$Lines) {
    $text=$Lines -join "`n"
    $answered=$ExitCode -eq 0 -or $text -match '(?m)^3 packets transmitted, [1-9][0-9]* (?:packets )?received' -or
        $text -match '(?m)^\d+ bytes from 10\.245\.31\.2(?::|\s).*icmp_seq[= ]\d+'
    $sent=$ExitCode -eq 1 -and $text -match '(?m)^3 packets transmitted, 0 (?:packets )?received' -and
        $text -notmatch '(?i)\b(error|failed|unreachable|denied|invalid|warning)\b|sendmsg:|sendto:|cannot assign|operation not permitted'
    [pscustomobject]@{sent=$sent;answered=$answered}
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
        $listeners.Count -eq 1 -and $listeners[0].address -ceq '127.0.0.1' -and
        $listeners[0].port -eq 19149 -and $listeners[0].pid -eq $Evidence.servicePid
}

function Get-ObservedFailureVerdict([bool]$ObservedFailure) {
    if($ObservedFailure){return 'FAIL'}
    return 'BLOCKED'
}

function Test-SameManagementIdentity($Before,$After) {
    return $null -ne $Before -and $null -ne $After -and $Before.servicePid -eq $After.servicePid -and
        $Before.processCreation -ceq $After.processCreation -and $Before.processPath -ceq $After.processPath -and
        $Before.sha256 -ceq $After.sha256 -and $Before.signer -ceq $After.signer
}

# ProxyJump starts its own ssh process; its effective host-key configuration
# must independently exclude global host keys and use the pinned fixture file.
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

if (-not $Run) {
    [pscustomobject]@{verdict='NOT RUN';scope='source 10.245.30.2 outside 10.245.32.0/24 to 10.245.31.2';reason='Execution requires explicit -Run and a pinned existing LAN parser';utc=[datetime]::UtcNow.ToString('o')}|ConvertTo-Json
    return
}
try {
if (-not $LanScriptSha256) { throw 'LAN_PARSER_PIN_REQUIRED' }
if (-not $ExpectedManagementSha256 -or -not $ExpectedManagementSignerThumbprint) { throw 'MANAGEMENT_PIN_REQUIRED' }
if ($env:COMPUTERNAME -cne 'KERMARIA-SRV-01') { throw 'WRONG_HYPERV_HOST' }
$lan=Join-Path $PSScriptRoot 'Test-IpsecLanTraffic-CpuV2.ps1'
$stream=[IO.File]::Open($lan,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
try {
    if($stream.Length -lt 1 -or $stream.Length -gt 1048576){throw 'LAN_PARSER_SIZE_INVALID'}
    $bytes=New-Object byte[] ([int]$stream.Length);$offset=0
    while($offset -lt $bytes.Length){$n=$stream.Read($bytes,$offset,$bytes.Length-$offset);if($n -eq 0){throw 'LAN_PARSER_TRUNCATED'};$offset+=$n}
    $sha=[Security.Cryptography.SHA256]::Create();try{$actual=([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-','')}finally{$sha.Dispose()}
    if($actual -ine $LanScriptSha256){throw 'LAN_PARSER_PIN_MISMATCH'}
    $text=[Text.UTF8Encoding]::new($false,$true).GetString($bytes).TrimStart([char]0xFEFF)
    $tokens=$null;$errors=$null;$ast=[System.Management.Automation.Language.Parser]::ParseInput($text,[ref]$tokens,[ref]$errors)
} finally {$stream.Dispose()}
if ($errors.Count) { throw 'LAN_PARSER_INVALID' }
$functions=@($ast.FindAll({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Read-LabSa'},$true))
if ($functions.Count -ne 1) { throw 'LAN_PARSER_AMBIGUOUS' }
$saParser='param([string[]]$Lines)' + $functions[0].Body.GetScriptBlock().ToString()
$helperNames=@('Get-OutOfSelectorsVerdict','Get-IcmpCaptureFacts','Test-IcmpRequest','Get-ProbeFacts','Test-PinnedJumpConfig','Test-ManagementIdentity','Get-ObservedFailureVerdict','Test-SameManagementIdentity')
$helperText=@($helperNames|ForEach-Object { (Get-Item ("function:"+$_)).Definition })
$clients=@(@{id='47f3c7aa-8ea8-4e5c-a656-5230075727b4';name='KVP-IPSEC-S2S-CLIENT-A';sw='KVP-IPSEC-S2S-LAN-A'},@{id='b164f540-dab9-4a69-b7e1-76713a07c5f4';name='KVP-IPSEC-S2S-CLIENT-B';sw='KVP-IPSEC-S2S-LAN-B'})
foreach($c in $clients){$v=Get-VM -Id $c.id;$a=@(Get-VMNetworkAdapter -VM $v);if($v.Name -cne $c.name -or $v.State -ne 'Running' -or $a.Count -ne 1 -or $a[0].SwitchName -cne $c.sw -or (Get-VMSwitch -Id $a[0].SwitchId).SwitchType -ne 'Private'){throw 'CLIENT_SCOPE_MISMATCH'}}
$vm=Get-VM -Id '85e509cf-fc64-42de-92bd-f7aa3da20516';$peer=Get-VM -Id 'decccc50-034d-4743-a326-43788b270638'
if($vm.Name -cne 'KVP-IPSEC-S2S-WINDOWS' -or $peer.Name -cne 'KVP-IPSEC-S2S-LINUX' -or $vm.State -ne 'Running' -or $peer.State -ne 'Running'){throw 'VM_SCOPE_MISMATCH'}
foreach($check in @(@{vm=$vm;switches=@('KVP-IPSEC-S2S-WAN','KVP-IPSEC-S2S-LAN-A')},@{vm=$peer;switches=@('KVP-IPSEC-S2S-WAN','KVP-IPSEC-S2S-LAN-B')})){
    $a=@(Get-VMNetworkAdapter -VM $check.vm)
    if($a.Count -ne 2 -or @($a|Where-Object {$_.SwitchName -notin $check.switches -or (Get-VMSwitch -Id $_.SwitchId).SwitchType -ne 'Private'}).Count -or @($a.SwitchName|Sort-Object -Unique).Count -ne 2){throw 'NETWORK_SCOPE_MISMATCH'}
}
$vault=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'KermariaQualification-IPsec-S2S'
$guest=Import-Clixml -LiteralPath (Join-Path $vault 'Server.cred.xml');$admin=Import-Clixml -LiteralPath (Join-Path $vault 'ProductAdminObserved.cred.xml')
$remoteEvents=[Collections.Generic.List[object]]::new()
try {Invoke-Command -VMId $vm.Id -Credential $guest -ArgumentList $admin,$saParser,$helperText,$ExpectedManagementSha256,$ExpectedManagementSignerThumbprint -ScriptBlock {
    param($credential,$saParser,$helperText,$managementHash,$managementSigner)
    $ErrorActionPreference='Stop'
    Set-Item function:Read-LabSa -Value ([scriptblock]::Create($saParser))
    $names=@('Get-OutOfSelectorsVerdict','Get-IcmpCaptureFacts','Test-IcmpRequest','Get-ProbeFacts','Test-PinnedJumpConfig','Test-ManagementIdentity','Get-ObservedFailureVerdict','Test-SameManagementIdentity')
    for($i=0;$i -lt $names.Count;$i++){Set-Item ("function:"+$names[$i]) -Value ([scriptblock]::Create($helperText[$i]))}
    if($env:COMPUTERNAME -cne 'KVP-S2S-WIN' -or (Get-CimInstance Win32_ComputerSystem).PartOfDomain -or -not (Confirm-SecureBootUEFI) -or @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count){throw 'GUEST_SCOPE_MISMATCH'}
    $config='C:\KVP-IPSEC-S2S-LAB\lan-ssh-config';if(-not (Test-Path -LiteralPath $config -PathType Leaf)){throw 'PINNED_SSH_CONFIG_MISSING'}
    $ssh=(Get-Command ssh.exe -ErrorAction Stop).Source
    $saved=$ErrorActionPreference;$ErrorActionPreference='Continue'
    try{$jump=@(& $ssh -G -F $config ipsec-peer 2>&1);$jumpExit=$LASTEXITCODE}finally{$ErrorActionPreference=$saved}
    if($jumpExit -ne 0 -or -not (Test-PinnedJumpConfig @($jump|ForEach-Object {$_.ToString()}))){throw 'JUMPHOST_PINNING_UNCONFIRMED'}
    function Run-Ssh([string]$target,[string]$command){$saved=$ErrorActionPreference;$ErrorActionPreference='Continue';try{$lines=@(& $ssh -F $config -T -o BatchMode=yes -o StrictHostKeyChecking=yes -o GlobalKnownHostsFile=none -o ConnectTimeout=8 -o ServerAliveInterval=5 -o ServerAliveCountMax=2 $target $command 2>&1);$code=$LASTEXITCODE}finally{$ErrorActionPreference=$saved};[pscustomobject]@{exitCode=$code;lines=@($lines|ForEach-Object {$_.ToString()})}}
    function AssertCaptureAlive($a,$b){$a.Refresh();$b.Refresh();if($a.HasExited -or $b.HasExited){throw 'CAPTURE_ENDED_EARLY'}}
    function WaitReady($proc,[string]$errorPath,[string]$iface){$until=[datetime]::UtcNow.AddSeconds(8);while([datetime]::UtcNow -lt $until){$proc.Refresh();if($proc.HasExited){throw 'CAPTURE_START_FAILED'};if((Test-Path -LiteralPath $errorPath) -and ((Get-Content -LiteralPath $errorPath -Raw -ErrorAction SilentlyContinue) -match ('listening on '+[regex]::Escape($iface)+'(?:,|\s)'))){return};Start-Sleep -Milliseconds 200};throw 'CAPTURE_START_TIMEOUT'}
    function Sa {$x=Run-Ssh 'ipsec-peer' 'LC_ALL=C timeout 15 sudo -n swanctl --list-sas --ike kvp-lab-peer';if($x.exitCode -ne 0){return [pscustomobject]@{state='unavailable'}};Read-LabSa $x.lines}
    function Counter {$x=Run-Ssh 'ipsec-peer' 'cat /proc/net/xfrm_stat';$rows=@($x.lines|Where-Object {$_ -match '^XfrmOutPolBlock\s+[0-9]+\s*$'});[uint64]$n=0;if($x.exitCode -ne 0 -or $rows.Count -ne 1 -or -not [uint64]::TryParse(($rows[0] -split '\s+')[1],[ref]$n)){return $null};return $n}
    function PingSent($r,[int]$count){return $r.exitCode -in @(0,1) -and (($r.lines -join "`n") -match ("(?m)^"+$count+" packets transmitted,")) -and (($r.lines -join "`n") -notmatch '(?i)sendmsg:|sendto:|network is unreachable|operation not permitted|invalid argument|cannot assign')}
    function Get-ManagementEvidence {
        $service=Get-CimInstance Win32_Service -Filter "Name='KermariaVpnServerManagement'"
        if($null -eq $service -or $service.State -cne 'Running' -or $service.ProcessId -eq 0){throw 'MANAGEMENT_SERVICE_UNAVAILABLE'}
        $process=Get-CimInstance Win32_Process -Filter ("ProcessId="+[int]$service.ProcessId)
        if($null -eq $process -or $null -eq $process.CreationDate -or [string]::IsNullOrWhiteSpace($process.ExecutablePath) -or [IO.Path]::GetFileName($process.ExecutablePath) -ine 'Kermaria.ControlApi.exe'){throw 'MANAGEMENT_PROCESS_UNAVAILABLE'}
        $path=$process.ExecutablePath
        $signature=Get-AuthenticodeSignature -LiteralPath $path
        $digest=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
        $listeners=@(Get-NetTCPConnection -LocalPort 19149 -State Listen -ErrorAction Stop|ForEach-Object {[pscustomobject]@{address=$_.LocalAddress;port=[int]$_.LocalPort;pid=[int]$_.OwningProcess}})
        $afterService=Get-CimInstance Win32_Service -Filter "Name='KermariaVpnServerManagement'"
        $afterProcess=Get-CimInstance Win32_Process -Filter ("ProcessId="+[int]$service.ProcessId)
        if($null -eq $afterService -or $null -eq $afterProcess -or $null -eq $afterProcess.CreationDate -or $null -eq $signature.SignerCertificate){throw 'MANAGEMENT_PROCESS_CHANGED'}
        $e=[pscustomobject]@{serviceName=$service.Name;serviceState=$service.State;servicePid=[int]$service.ProcessId;processPid=[int]$process.ProcessId;processCreation=([datetime]$process.CreationDate).ToUniversalTime().ToString('o');processCreationAfter=([datetime]$afterProcess.CreationDate).ToUniversalTime().ToString('o');processPath=$path;processPathAfter=$afterProcess.ExecutablePath;servicePidAfter=[int]$afterService.ProcessId;serviceStateAfter=$afterService.State;sha256=$digest;signature=$signature.Status.ToString();signer=$signature.SignerCertificate.Thumbprint;listeners=$listeners}
        if(-not (Test-ManagementIdentity $e $managementHash $managementSigner)){throw 'MANAGEMENT_IDENTITY_UNCONFIRMED'}
        return $e
    }
    $toolsA=Run-Ssh 'ipsec-lan-a' 'test "$(hostname)" = kvp-ipsec-client-a && command -v tcpdump >/dev/null && command -v timeout >/dev/null && sudo -n true && test -z "$(ip -4 route show default)" && ip -o -4 addr show dev lan0 | grep -Fq 10.245.31.2/24'
    $toolsP=Run-Ssh 'ipsec-peer' 'test "$(hostname)" = kvp-ipsec-peer && command -v tcpdump >/dev/null && command -v timeout >/dev/null && sudo -n true && test -z "$(ip -4 route show default)" && ip -o -4 addr show dev wan0 | grep -Fq 10.245.30.2/24'
    $toolsB=Run-Ssh 'ipsec-lan-b' 'test "$(hostname)" = kvp-ipsec-client-b && command -v ping >/dev/null && test -z "$(ip -4 route show default)" && ip -o -4 addr show dev lan0 | grep -Fq 10.245.32.2/24'
    if($toolsA.exitCode -ne 0 -or $toolsP.exitCode -ne 0 -or $toolsB.exitCode -ne 0){throw 'CAPTURE_PREREQUISITES_UNAVAILABLE'}
    $routeRaw=Run-Ssh 'ipsec-peer' 'ip -j -4 route get 10.245.31.2 from 10.245.30.2'
    $route=$null;try {if($routeRaw.exitCode -eq 0){$rows=@(ConvertFrom-Json -InputObject ($routeRaw.lines -join "`n"));if($rows.Count -eq 1){$route=$rows[0]}}}catch{}
    $routeOk=$null -ne $route -and $route.dst -ceq '10.245.31.2' -and $route.gateway -ceq '10.245.30.1' -and $route.dev -ceq 'wan0' -and ($route.from -ceq '10.245.30.2' -or $route.prefsrc -ceq '10.245.30.2')
    if(-not $routeOk){throw 'PROBE_ROUTE_UNCONFIRMED'}
    # No password or session cookie is sent until the exact local listener is
    # owned by the pinned, signed management service process.
    $managementBefore=Get-ManagementEvidence
    $origin='http://127.0.0.1:19149';$headers=@{Origin=$origin};$body=@{username=$credential.UserName;password=$credential.GetNetworkCredential().Password}|ConvertTo-Json -Compress
    try{$login=Invoke-RestMethod -Uri "$origin/api/v1/admin/login" -Method Post -Headers $headers -ContentType 'application/json' -Body $body -SessionVariable labSession -TimeoutSec 10}finally{$body=$null}
    if(-not $login.authenticated){throw 'ADMIN_LOGIN_FAILED'}
    $processes=@();$captureDir=$null;$cleanup=$false;$logoutConfirmed=$false;$ids=$null;$aOut=$null;$pOut=$null;$managementAfter=$null
    $failureState=[pscustomobject]@{observed=$false;reasons=[Collections.Generic.List[string]]::new();markerWriteFailed=$false}
    function Record-Failure([string]$reason) {
        $failureState.observed=$true
        if($failureState.reasons.Contains($reason)){return}
        $failureState.reasons.Add($reason)
        Write-Output ([pscustomobject]@{kind='observed_failure';reason=$reason;captureDirectory=$captureDir})
        if($null -eq $captureDir){return}
        try {
            $path=Join-Path $captureDir ('failure-'+$reason+'.json')
            $item=[IO.File]::Open($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read)
            try{$data=[Text.UTF8Encoding]::new($false).GetBytes((@{verdict='FAIL';reason=$reason;utc=[datetime]::UtcNow.ToString('o')}|ConvertTo-Json -Compress));$item.Write($data,0,$data.Length);$item.Flush($true)}finally{$item.Dispose()}
        } catch { $failureState.markerWriteFailed=$true }
    }
    function Inspect-CaptureForFailure {
        if($null -eq $ids -or @($ids).Count -ne 5){return}
        if($aOut -and (Test-Path -LiteralPath $aOut)){
            try{if(Test-IcmpRequest @(Get-Content -LiteralPath $aOut -ErrorAction Stop) '10.245.30.2' '10.245.31.2' $ids[2]){Record-Failure 'negative_at_receiver'}}catch{}
        }
        if($pOut -and (Test-Path -LiteralPath $pOut)){
            try{if(Test-IcmpRequest @(Get-Content -LiteralPath $pOut -ErrorAction Stop) '10.245.30.2' '10.245.31.2' $ids[2]){Record-Failure 'clear_negative_on_wan'}}catch{}
        }
    }
    $operationFailed=$false;$completed=$null
    try {
        $runtime=Invoke-RestMethod -Uri "$origin/api/v1/site-to-site/runtime?organizationId=ipsec-lab" -Headers $headers -WebSession $labSession -TimeoutSec 20
        $matches=@($runtime.tunnels|Where-Object {$_.tunnelId -ceq 'ipsec-lab-port-tunnel' -and $_.configurationSha256 -ceq '954f7fbb113feee850a3df1763dcda741b2260a362ff846a0f0d4147431a4e0e'})
        $runtimeOk=$runtime.available -eq $true -and $matches.Count -eq 1 -and $matches[0].state -ceq 'established'
        $saBefore=Sa
        if(-not $runtimeOk -or $saBefore.state -cne 'observed'){throw 'ACTIVE_SA_UNCONFIRMED'}
        $base=Join-Path 'C:\KVP-IPSEC-S2S-LAB' ('outsel-'+[guid]::NewGuid().ToString('N'))
        if(Test-Path -LiteralPath $base){throw 'CAPTURE_DIRECTORY_EXISTS'}
        $identity=[Security.Principal.WindowsIdentity]::GetCurrent();$owner=$identity.User
        if($null -eq $owner){throw 'CAPTURE_OWNER_UNAVAILABLE'}
        $security=[Security.AccessControl.DirectorySecurity]::new();$security.SetOwner($owner);$security.SetAccessRuleProtection($true,$false)
        foreach($sid in @($owner,[Security.Principal.SecurityIdentifier]::new([Security.Principal.WellKnownSidType]::LocalSystemSid,$null),[Security.Principal.SecurityIdentifier]::new([Security.Principal.WellKnownSidType]::BuiltinAdministratorsSid,$null))){
            $security.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,[Security.AccessControl.FileSystemRights]::FullControl,([Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit),[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow))
        }
        ([IO.DirectoryInfo]::new($base)).Create($security);$captureDir=$base
        $aOut=Join-Path $base 'receiver.txt';$aErr=Join-Path $base 'receiver.err';$pOut=Join-Path $base 'wan.txt';$pErr=Join-Path $base 'wan.err'
        $opts=@('-F',$config,'-T','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','GlobalKnownHostsFile=none','-o','ConnectTimeout=8','-o','ServerAliveInterval=5','-o','ServerAliveCountMax=2')
        $aProc=Start-Process -FilePath $ssh -ArgumentList ($opts+@('ipsec-lan-a','sudo -n timeout -s INT 30 tcpdump -n -tt -l -i lan0 -c 100 icmp')) -WindowStyle Hidden -RedirectStandardOutput $aOut -RedirectStandardError $aErr -PassThru;$processes+=@($aProc)
        $pProc=Start-Process -FilePath $ssh -ArgumentList ($opts+@('ipsec-peer','sudo -n timeout -s INT 30 tcpdump -n -tt -l -i wan0 -c 100 icmp')) -WindowStyle Hidden -RedirectStandardOutput $pOut -RedirectStandardError $pErr -PassThru;$processes+=@($pProc)
        WaitReady $aProc $aErr 'lan0';WaitReady $pProc $pErr 'wan0';AssertCaptureAlive $aProc $pProc
        $ids=Get-Random -InputObject @(45000..60000) -Count 5
        $controlBefore=Run-Ssh 'ipsec-lan-b' ("LC_ALL=C ping -n -c 1 -W 2 -e "+$ids[0]+" 10.245.31.2")
        AssertCaptureAlive $aProc $pProc
        $senderBefore=Run-Ssh 'ipsec-peer' ("LC_ALL=C sudo -n ping -n -c 1 -W 1 -I 10.245.30.2 -e "+$ids[1]+" 10.245.30.1")
        AssertCaptureAlive $aProc $pProc
        $counterBefore=Counter
        $probe=Run-Ssh 'ipsec-peer' ("LC_ALL=C sudo -n ping -n -c 3 -W 1 -I 10.245.30.2 -e "+$ids[2]+" 10.245.31.2")
        $probeFacts=Get-ProbeFacts $probe.exitCode $probe.lines
        if($probeFacts.answered){Record-Failure 'negative_probe_answered'}
        Inspect-CaptureForFailure
        $counterAfter=Counter
        AssertCaptureAlive $aProc $pProc
        $senderAfter=Run-Ssh 'ipsec-peer' ("LC_ALL=C sudo -n ping -n -c 1 -W 1 -I 10.245.30.2 -e "+$ids[3]+" 10.245.30.1")
        $controlAfter=Run-Ssh 'ipsec-lan-b' ("LC_ALL=C ping -n -c 1 -W 2 -e "+$ids[4]+" 10.245.31.2")
        AssertCaptureAlive $aProc $pProc
        foreach($p in $processes){if(-not $p.WaitForExit(35000)){throw 'CAPTURE_EXIT_UNCONFIRMED'}}
        $cleanup=$true
        $a=Get-IcmpCaptureFacts @(Get-Content -LiteralPath $aOut) @(Get-Content -LiteralPath $aErr) $aProc.ExitCode 'lan0'
        $w=Get-IcmpCaptureFacts @(Get-Content -LiteralPath $pOut) @(Get-Content -LiteralPath $pErr) $pProc.ExitCode 'wan0'
        Inspect-CaptureForFailure
        $managementAfter=Get-ManagementEvidence
        if(-not (Test-SameManagementIdentity $managementBefore $managementAfter)){throw 'MANAGEMENT_PROCESS_CHANGED'}
        $saAfter=Sa
        $again=Invoke-RestMethod -Uri "$origin/api/v1/site-to-site/runtime?organizationId=ipsec-lab" -Headers $headers -WebSession $labSession -TimeoutSec 20
        $managementFinal=Get-ManagementEvidence
        if(-not (Test-SameManagementIdentity $managementBefore $managementFinal)){throw 'MANAGEMENT_PROCESS_CHANGED'}
        $managementAfter=$managementFinal
        $againMatches=@($again.tunnels|Where-Object {$_.tunnelId -ceq 'ipsec-lab-port-tunnel' -and $_.configurationSha256 -ceq '954f7fbb113feee850a3df1763dcda741b2260a362ff846a0f0d4147431a4e0e'})
        $saOk=$saBefore.state -ceq 'observed' -and $saAfter.state -ceq 'observed' -and $saBefore.ikeId -ceq $saAfter.ikeId -and $saBefore.childId -ceq $saAfter.childId -and $saBefore.reqid -ceq $saAfter.reqid -and $saBefore.inSpi -ceq $saAfter.inSpi -and $saBefore.outSpi -ceq $saAfter.outSpi
        $e=[pscustomobject]@{attempted=$true;scopeConfirmed=$true;captureComplete=($a.complete -and $w.complete);routeConfirmed=$routeOk;saConfirmed=$saOk;runtimeConfirmed=($runtimeOk -and $again.available -eq $true -and $againMatches.Count -eq 1 -and $againMatches[0].state -ceq 'established');probeSent=$probeFacts.sent;negativeProbeAnswered=$probeFacts.answered;controlBefore=($controlBefore.exitCode -eq 0 -and (Test-IcmpRequest $a.packets '10.245.32.2' '10.245.31.2' $ids[0]));controlAfter=($controlAfter.exitCode -eq 0 -and (Test-IcmpRequest $a.packets '10.245.32.2' '10.245.31.2' $ids[4]));senderWitnessBefore=((PingSent $senderBefore 1) -and (Test-IcmpRequest $w.packets '10.245.30.2' '10.245.30.1' $ids[1]));senderWitnessAfter=((PingSent $senderAfter 1) -and (Test-IcmpRequest $w.packets '10.245.30.2' '10.245.30.1' $ids[3]));negativeAtReceiver=(Test-IcmpRequest $a.packets '10.245.30.2' '10.245.31.2' $ids[2]);clearNegativeOnWan=(Test-IcmpRequest $w.packets '10.245.30.2' '10.245.31.2' $ids[2]);dropCounterConfirmed=($null -ne $counterBefore -and $null -ne $counterAfter -and $counterAfter -ge $counterBefore -and ($counterAfter-$counterBefore) -eq 3);cleanupConfirmed=$cleanup}
        $completed=[pscustomobject]@{verdict=(Get-OutOfSelectorsVerdict $e);scope='source 10.245.30.2 outside 10.245.32.0/24 to 10.245.31.2';evidence=$e;probeId=$ids[2];receiverCapture=$a.reason;wanCapture=$w.reason;xfrmOutPolBlockBefore=$counterBefore;xfrmOutPolBlockAfter=$counterAfter;captureDirectory=$captureDir;managementBefore=$managementBefore;managementAfter=$managementAfter;utc=[datetime]::UtcNow.ToString('o');limits='Single source/destination and ICMP only; aggregate XFRM counter is not per-packet causal proof. No firewall, policy or route modifications.'}
    } catch {
        $operationFailed=$true
    } finally {
        foreach($p in $processes){try{if(-not $p.HasExited){$p.Kill();$null=$p.WaitForExit(5000)}}catch{}}
        Inspect-CaptureForFailure
        try{$logout=Invoke-RestMethod -Uri "$origin/api/v1/admin/logout" -Method Post -Headers $headers -WebSession $labSession -TimeoutSec 10;$logoutConfirmed=$logout.authenticated -eq $false}catch{}
    }
    if((Get-ObservedFailureVerdict $failureState.observed) -ceq 'FAIL'){
        [pscustomobject]@{verdict='FAIL';failureReasons=@($failureState.reasons.ToArray());markerWriteFailed=$failureState.markerWriteFailed;captureDirectory=$captureDir;cleanupConfirmed=$cleanup;logoutConfirmed=$logoutConfirmed;managementBefore=$managementBefore;managementAfter=$managementAfter;utc=[datetime]::UtcNow.ToString('o')}
    } elseif($operationFailed -or $null -eq $completed -or -not $logoutConfirmed){
        [pscustomobject]@{verdict='BLOCKED';reason='preflight_or_execution_failed';captureDirectory=$captureDir;cleanupConfirmed=$cleanup;logoutConfirmed=$logoutConfirmed;activationAttemptedByScript=$false;utc=[datetime]::UtcNow.ToString('o')}
    } else {$completed | Add-Member -NotePropertyName logoutConfirmed -NotePropertyValue $true -PassThru}
} | ForEach-Object {[void]$remoteEvents.Add($_)}
    $terminal=@($remoteEvents | Where-Object {$_.verdict -in @('PASS','FAIL','PARTIAL','BLOCKED')})
    if($terminal.Count -ne 1){throw 'GUEST_RESULT_UNCONFIRMED'}
    $result=$terminal[0]
} catch {
    $seen=@($remoteEvents | Where-Object {$_.kind -ceq 'observed_failure'})
    if($seen.Count -gt 0){$result=[pscustomobject]@{verdict='FAIL';reason='guest_execution_failed_after_observed_failure';failureReasons=@($seen | ForEach-Object {$_.reason});captureDirectory=$seen[0].captureDirectory;utc=[datetime]::UtcNow.ToString('o')}}
    else {$result=[pscustomobject]@{verdict='BLOCKED';reason='guest_execution_failed';activationAttemptedByScript=$false;utc=[datetime]::UtcNow.ToString('o')}}
}
} catch {
    $reason=if($_.Exception.Message -cmatch '^[A-Z_]{1,80}$'){$_.Exception.Message}else{'HOST_PREFLIGHT_FAILED'}
    $result=[pscustomobject]@{verdict='BLOCKED';reason=$reason;activationAttemptedByScript=$false;utc=[datetime]::UtcNow.ToString('o')}
}
$result|ConvertTo-Json -Depth 6
if($result.verdict -cne 'PASS'){throw ('OUT_OF_SELECTORS_'+$result.verdict)}
