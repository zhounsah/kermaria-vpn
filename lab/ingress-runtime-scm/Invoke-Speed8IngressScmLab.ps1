[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$FixtureZip,
    [Parameter(Mandatory)][ValidatePattern('^[a-fA-F0-9]{64}$')][string]$FixtureSha256,
    [Parameter(Mandatory)][guid]$FixtureId,
    [Parameter(Mandatory)][string]$CredentialPath,
    [Parameter(Mandatory)][string]$ReportPath,
    [ValidateRange(30,900)][int]$GuestReadyTimeoutSeconds = 300,
    [ValidateRange(30,1800)][int]$TaskTimeoutSeconds = 600,
    [ValidateRange(30,600)][int]$ShutdownTimeoutSeconds = 180
)

# LAB ONLY. The operator must review the fixture and this script before execution.
# This launcher retains its uniquely named staging directories for diagnosis.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$id = $FixtureId.ToString('D')
if ($FixtureId -eq [guid]::Empty) { throw 'FIXTURE_ID_EMPTY' }
$hostRoot = "C:\LAB_ONLY\KVP-INGRESS-TRANSFER-$id"
$guestRoot = "C:\LAB_ONLY\KVP-INGRESS-RUNTIME-$id"
$taskName = "KVP-IngressRuntime-$id"
$report = [ordered]@{ fixtureId=$id; sha256=$FixtureSha256.ToUpperInvariant(); hostRoot=$hostRoot; guestRoot=$guestRoot; taskName=$taskName; startedUtc=[datetime]::UtcNow.ToString('o'); finishedUtc=$null; status='FAILED'; phase='local-preflight'; error=$null; result=$null }
$session = $null
$job = $null
$credential = $null
$reportFull = $null

try {
    $reportFull = [IO.Path]::GetFullPath($ReportPath)
    if (Test-Path -LiteralPath $reportFull) { throw 'REPORT_ALREADY_EXISTS' }
    if (-not (Test-Path -LiteralPath (Split-Path -Parent $reportFull) -PathType Container)) { throw 'REPORT_PARENT_MISSING' }
    $zip = Get-Item -LiteralPath $FixtureZip -ErrorAction Stop
    if ($zip.PSIsContainer -or $zip.Extension -ine '.zip' -or $zip.Length -gt 200MB -or $zip.Length -eq 0) { throw 'FIXTURE_ZIP_SIZE_OR_TYPE_INVALID' }
    if ((Get-FileHash -LiteralPath $zip.FullName -Algorithm SHA256).Hash -ine $FixtureSha256) { throw 'LOCAL_FIXTURE_HASH_MISMATCH' }
    # Reject traversal, duplicate/case-colliding entries, links, expansion bombs and
    # launcher-owned names before any remote action. No executable is run locally.
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive = [IO.Compression.ZipFile]::OpenRead($zip.FullName)
    try {
        $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        $total = [long]0
        $hasRunner = $false; $hasHost = $false
        if ($archive.Entries.Count -gt 500) { throw 'FIXTURE_TOO_MANY_ENTRIES' }
        foreach ($entry in $archive.Entries) {
            $name = $entry.FullName
            if ($name -notmatch '^(host|runner)/[A-Za-z0-9_. /-]*$' -or $name.Contains('\') -or $name.Contains(':') -or @($name.Split('/') | Where-Object { $_ -eq '.' -or $_ -eq '..' -or $_ -match '[ .]$' -or $_ -match '^(?i:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\.|$)' }).Count -gt 0) { throw 'FIXTURE_ENTRY_PATH_INVALID' }
            if (-not $seen.Add($name.TrimEnd('/'))) { throw 'FIXTURE_DUPLICATE_ENTRY' }
            if (($entry.ExternalAttributes -shr 16 -band 0xF000) -eq 0xA000) { throw 'FIXTURE_LINK_REJECTED' }
            $total += $entry.Length
            if ($total -gt 256MB -or $entry.Length -gt 140MB) { throw 'FIXTURE_EXPANSION_LIMIT' }
            if ($name -ceq 'runner/IngressRuntimeScmLab.exe') { $hasRunner = $true }
            if ($name.StartsWith('host/', [StringComparison]::Ordinal) -and -not $name.EndsWith('/')) { $hasHost = $true }
        }
        if (-not $hasRunner -or -not $hasHost) { throw 'FIXTURE_CONTENT_MISSING' }
    } finally { $archive.Dispose() }

    $credFile = Get-Item -LiteralPath $CredentialPath -ErrorAction Stop
    if ($credFile.PSIsContainer -or ($credFile.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'CREDENTIAL_PATH_INVALID' }
    $acl = Get-Acl -LiteralPath $credFile.FullName
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $allowed = @($me,'S-1-5-18','S-1-5-32-544')
    $ownerSid = (New-Object Security.Principal.NTAccount($acl.Owner)).Translate([Security.Principal.SecurityIdentifier]).Value
    if ($ownerSid -notin $allowed) { throw 'CREDENTIAL_OWNER_NOT_PRIVATE' }
    foreach ($ace in $acl.Access) {
        if ($ace.AccessControlType -eq 'Allow' -and $ace.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -notin $allowed) { throw 'CREDENTIAL_ACL_NOT_PRIVATE' }
    }
    $credential = Import-Clixml -LiteralPath $credFile.FullName
    if ($credential -isnot [pscredential]) { throw 'CREDENTIAL_TYPE_INVALID' }

    $report.phase = 'hypervisor-preflight'
    $options = New-PSSessionOption -OpenTimeout 30000 -OperationTimeout 60000
    $session = New-PSSession -ComputerName 'KERMARIA-SRV-01.home.bzh' -SessionOption $options -ErrorAction Stop
    Invoke-Command -Session $session -ArgumentList $hostRoot -ScriptBlock {
        param($root)
        $ErrorActionPreference='Stop'
        if ($env:COMPUTERNAME -cne 'KERMARIA-SRV-01' -or [guid](Get-CimInstance Win32_ComputerSystemProduct).UUID -ne [guid]'4c4c4544-004c-4e10-8053-b7c04f563333') { throw 'HOST_IDENTITY_MISMATCH' }
        $vm = Get-VM -Id 'd65dce9c-1f70-4285-b57d-f2cbeb847b72' -ErrorAction Stop
        $nic = @(Get-VMNetworkAdapter -VM $vm)
        if ($vm.Name -cne 'KVP-SPEED8-CLIENT-20261110' -or $vm.State -ne 'Off' -or $nic.Count -ne 1 -or $nic[0].SwitchId -ne [guid]'610823e6-33aa-49dd-9772-bb9251439b64') { throw 'VM_SCOPE_OR_STATE_MISMATCH' }
        if ((Get-VMSwitch -Id $nic[0].SwitchId).SwitchType -ne 'Private' -or @(Get-VMCheckpoint -VM $vm).Count -lt 1) { throw 'SWITCH_OR_CHECKPOINT_MISMATCH' }
        if (Test-Path -LiteralPath $root) { throw 'HOST_STAGE_ALREADY_EXISTS' }
        if ((Test-Path -LiteralPath 'C:\LAB_ONLY') -and ((Get-Item -LiteralPath 'C:\LAB_ONLY').Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'HOST_LAB_ROOT_REPARSE' }
        [IO.Directory]::CreateDirectory($root) | Out-Null
        & icacls.exe $root /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'HOST_STAGE_ACL_FAILED' }
        & icacls.exe $root /setowner '*S-1-5-32-544' | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'HOST_STAGE_OWNER_FAILED' }
        $acl=Get-Acl -LiteralPath $root
        if (-not $acl.AreAccessRulesProtected -or @($acl.Access | Where-Object { $_.IsInherited -or ($_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -notin @('S-1-5-18','S-1-5-32-544')) }).Count) { throw 'HOST_STAGE_ACL_INVALID' }
    }
    $report.phase = 'transfer-to-hypervisor'
    Copy-Item -LiteralPath $zip.FullName -Destination "$hostRoot\fixture.zip" -ToSession $session -ErrorAction Stop
    $report.phase = 'remote-run'
    # One bounded remote job owns the VM lifecycle. The outer deadline is a
    # last-resort transport guard: timeout leaves state UNKNOWN for operator review.
    $job = Invoke-Command -Session $session -AsJob -ArgumentList $credential,$hostRoot,$guestRoot,$taskName,$FixtureSha256,$GuestReadyTimeoutSeconds,$TaskTimeoutSeconds,$ShutdownTimeoutSeconds -ScriptBlock {
        param($cred,$hostRoot,$root,$task,$hash,$readySeconds,$taskSeconds,$shutdownSeconds)
        $ErrorActionPreference='Stop'
        $vmId=[guid]'d65dce9c-1f70-4285-b57d-f2cbeb847b72'
        $switchId=[guid]'610823e6-33aa-49dd-9772-bb9251439b64'
        $out=[ordered]@{phase='preflight'; startedVm=$false; guestVerified=$false; taskTerminal=$false; taskRemoved=$false; serviceAbsent=$false; vmOff=$false; exitCode=$null; stdout=$null; stderr=$null; wrapperError=$null; guestConnectError=$null; error=$null; cleanupError=$null}
        $guest=$null; $startAttempted=$false; $taskAttempted=$false
        try {
            if ($env:COMPUTERNAME -cne 'KERMARIA-SRV-01' -or [guid](Get-CimInstance Win32_ComputerSystemProduct).UUID -ne [guid]'4c4c4544-004c-4e10-8053-b7c04f563333') { throw 'HOST_IDENTITY_MISMATCH' }
            $vm=Get-VM -Id $vmId; $nic=@(Get-VMNetworkAdapter -VM $vm)
            if ($vm.Name -cne 'KVP-SPEED8-CLIENT-20261110' -or $vm.State -ne 'Off' -or $nic.Count -ne 1 -or $nic[0].SwitchId -ne $switchId -or (Get-VMSwitch -Id $switchId).SwitchType -ne 'Private' -or @(Get-VMCheckpoint -VM $vm).Count -lt 1) { throw 'VM_SCOPE_OR_STATE_DRIFT' }
            if ((Get-FileHash -LiteralPath "$hostRoot\fixture.zip" -Algorithm SHA256).Hash -ine $hash) { throw 'HOST_FIXTURE_HASH_MISMATCH' }
            $out.phase='start'; $startAttempted=$true; Start-VM -VM $vm -ErrorAction Stop | Out-Null; $out.startedVm=$true
            $out.phase='guest-heartbeat'; $deadline=[datetime]::UtcNow.AddSeconds($readySeconds)
            do {
                $vm=Get-VM -Id $vmId -ErrorAction Stop
                $heartbeat=[string]$vm.Heartbeat
                if ($vm.State -eq 'Running' -and $heartbeat -like 'Ok*') { break }
                Start-Sleep -Seconds 2
            } while ([datetime]::UtcNow -lt $deadline)
            if ($vm.State -ne 'Running' -or $heartbeat -notlike 'Ok*') { throw 'GUEST_HEARTBEAT_TIMEOUT' }
            $out.phase='guest-connect'; $deadline=[datetime]::UtcNow.AddSeconds($readySeconds)
            do {
                try { $guest=New-PSSession -VMId $vmId -Credential $cred -ErrorAction Stop } catch {
                    $reason=$_.Exception.Message
                    $short=($reason -split '\r?\n' | Select-Object -First 1)
                    if ($short.Length -gt 300) { $short=$short.Substring(0,300) }
                    $out.guestConnectError=[pscustomobject]@{exceptionType=$_.Exception.GetType().Name; id=$_.FullyQualifiedErrorId; message=$short}
                    if ($reason -match '(?i)access is denied|logon failure|incorrect (user|password)|credential|authenti[cf]ication|identifiants|acc[eè]s refus|mot de passe') { throw 'GUEST_AUTHENTICATION_DENIED_NO_RETRY' }
                    if ($reason -notmatch '(?i)not running|not yet|not ready|boot|starting|timed? ?out|timeout|not available|unavailable|not responding|could not be found|n.est pas disponible|d[eé]marrage') { throw 'GUEST_CONNECT_NON_TRANSIENT_NO_RETRY' }
                    Start-Sleep -Seconds 3
                }
            } while (-not $guest -and [datetime]::UtcNow -lt $deadline)
            if (-not $guest) { throw 'GUEST_CONNECT_TIMEOUT' }
            $out.phase='guest-preflight'
            Invoke-Command -Session $guest -ArgumentList $root,$task -ScriptBlock {
                param($root,$task)
                $ErrorActionPreference='Stop'
                if ($env:COMPUTERNAME -cne 'KVP-SPEED8-CLI' -or [guid](Get-CimInstance Win32_ComputerSystemProduct).UUID -ne [guid]'ad8b4d49-9fc3-420a-885f-636d2980675c' -or (Get-CimInstance Win32_OperatingSystem).ProductType -ne 3) { throw 'GUEST_IDENTITY_MISMATCH' }
                if (@(Get-NetAdapter -Physical).Count -ne 1 -or @(Get-NetRoute -ErrorAction Stop | Where-Object { $_.DestinationPrefix -in @('0.0.0.0/0','::/0') }).Count -ne 0) { throw 'GUEST_NETWORK_SCOPE_MISMATCH' }
                if (Get-CimInstance Win32_Service -Filter "Name='KermariaVpnTcpIngress'" -ErrorAction Stop) { throw 'INGRESS_SERVICE_ALREADY_EXISTS' }
                if (Get-ScheduledTask -TaskName $task -TaskPath '\' -ErrorAction SilentlyContinue) { throw 'TASK_ALREADY_EXISTS' }
                if (Test-Path -LiteralPath $root) { throw 'GUEST_STAGE_ALREADY_EXISTS' }
                if ((Test-Path -LiteralPath 'C:\LAB_ONLY') -and ((Get-Item -LiteralPath 'C:\LAB_ONLY').Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'GUEST_LAB_ROOT_REPARSE' }
                [IO.Directory]::CreateDirectory($root) | Out-Null
                & icacls.exe $root /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
                if ($LASTEXITCODE -ne 0) { throw 'GUEST_STAGE_ACL_FAILED' }
                & icacls.exe $root /setowner '*S-1-5-32-544' | Out-Null
                if ($LASTEXITCODE -ne 0) { throw 'GUEST_STAGE_OWNER_FAILED' }
                $acl=Get-Acl -LiteralPath $root
                $owner=(New-Object Security.Principal.NTAccount($acl.Owner)).Translate([Security.Principal.SecurityIdentifier]).Value
                if ($owner -notin @('S-1-5-18','S-1-5-32-544') -or -not $acl.AreAccessRulesProtected -or @($acl.Access | Where-Object { $_.IsInherited -or ($_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -notin @('S-1-5-18','S-1-5-32-544')) }).Count) { throw 'GUEST_STAGE_ACL_INVALID' }
            }
            $out.guestVerified=$true
            $out.phase='guest-transfer'
            Copy-Item -LiteralPath "$hostRoot\fixture.zip" -Destination "$root\fixture.zip" -ToSession $guest -ErrorAction Stop
            $taskAttempted=$true
            Invoke-Command -Session $guest -ArgumentList $root,$task,$hash -ScriptBlock {
                param($root,$task,$hash)
                $ErrorActionPreference='Stop'
                if ((Get-FileHash -LiteralPath "$root\fixture.zip" -Algorithm SHA256).Hash -ine $hash) { throw 'GUEST_FIXTURE_HASH_MISMATCH' }
                Expand-Archive -LiteralPath "$root\fixture.zip" -DestinationPath $root -ErrorAction Stop
                if (-not (Test-Path -LiteralPath "$root\runner\IngressRuntimeScmLab.exe" -PathType Leaf)) { throw 'RUNNER_MISSING' }
                # The wrapper has no interpolated fixture text. It records exit only
                # after the child process and redirected streams have terminated.
                $wrapper=@'
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
try {
    $p = Start-Process -FilePath (Join-Path $root 'runner\IngressRuntimeScmLab.exe') -ArgumentList @('--lab-only', '--root', ('"' + $root + '"'), '--guest-marker', 'ad8b4d49-9fc3-420a-885f-636d2980675c') -RedirectStandardOutput (Join-Path $root 'stdout.txt') -RedirectStandardError (Join-Path $root 'stderr.txt') -Wait -PassThru -WindowStyle Hidden
    [IO.File]::WriteAllText((Join-Path $root 'exit.tmp'), [string]$p.ExitCode)
    [IO.File]::Move((Join-Path $root 'exit.tmp'), (Join-Path $root 'exit.txt'))
} catch {
    [IO.File]::WriteAllText((Join-Path $root 'wrapper-error.txt'), $_.Exception.ToString())
    throw
}
'@
                [IO.File]::WriteAllText("$root\wrapper.ps1", $wrapper, [Text.UTF8Encoding]::new($false))
                # Only this freshly created tree is adjusted. Refuse reparse points
                # before applying ACLs, and verify each item, including the ZIP.
                $items=@(Get-Item -LiteralPath $root) + @(Get-ChildItem -LiteralPath $root -Recurse -Force -ErrorAction Stop)
                foreach ($item in $items) {
                    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'GUEST_STAGE_REPARSE_POINT' }
                    if (-not $item.FullName.StartsWith($root + '\', [StringComparison]::OrdinalIgnoreCase) -and $item.FullName -ine $root) { throw 'GUEST_STAGE_PATH_ESCAPE' }
                }
                foreach ($item in $items) {
                    $grantSystem='*S-1-5-18:F'; $grantAdmins='*S-1-5-32-544:F'
                    if ($item.PSIsContainer) { $grantSystem='*S-1-5-18:(OI)(CI)F'; $grantAdmins='*S-1-5-32-544:(OI)(CI)F' }
                    & icacls.exe $item.FullName /inheritance:r /grant:r $grantSystem $grantAdmins | Out-Null
                    if ($LASTEXITCODE -ne 0) { throw 'GUEST_ITEM_ACL_FAILED' }
                    & icacls.exe $item.FullName /setowner '*S-1-5-32-544' | Out-Null
                    if ($LASTEXITCODE -ne 0) { throw 'GUEST_ITEM_OWNER_FAILED' }
                    $acl=Get-Acl -LiteralPath $item.FullName
                    $owner=(New-Object Security.Principal.NTAccount($acl.Owner)).Translate([Security.Principal.SecurityIdentifier]).Value
                    if ($owner -notin @('S-1-5-18','S-1-5-32-544') -or -not $acl.AreAccessRulesProtected -or @($acl.Access | Where-Object { $_.IsInherited -or ($_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -notin @('S-1-5-18','S-1-5-32-544')) }).Count) { throw 'GUEST_ITEM_ACL_INVALID' }
                }
                if (Get-CimInstance Win32_Service -Filter "Name='KermariaVpnTcpIngress'" -ErrorAction Stop) { throw 'INGRESS_SERVICE_APPEARED' }
                if (Get-ScheduledTask -TaskName $task -TaskPath '\' -ErrorAction SilentlyContinue) { throw 'TASK_APPEARED' }
                $action=New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument "-NoProfile -NonInteractive -File `"$root\wrapper.ps1`""
                $principal=New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
                $settings=New-ScheduledTaskSettingsSet -Hidden -ExecutionTimeLimit ([timespan]::Zero)
                Register-ScheduledTask -TaskName $task -TaskPath '\' -Action $action -Principal $principal -Settings $settings -ErrorAction Stop | Out-Null
                Start-ScheduledTask -TaskName $task -TaskPath '\' -ErrorAction Stop
            }
            $out.phase='task-poll'; $deadline=[datetime]::UtcNow.AddSeconds($taskSeconds)
            do {
                $state=Invoke-Command -Session $guest -ArgumentList $root,$task -ScriptBlock {
                    param($root,$task)
                    $t=Get-ScheduledTask -TaskName $task -TaskPath '\' -ErrorAction Stop
                    $i=Get-ScheduledTaskInfo -TaskName $task -TaskPath '\' -ErrorAction Stop
                    [pscustomobject]@{state=[string]$t.State; lastResult=$i.LastTaskResult; hasExit=(Test-Path -LiteralPath "$root\exit.txt"); wrapperError=(Test-Path -LiteralPath "$root\wrapper-error.txt")}
                }
                if ($state.state -ne 'Running' -and ($state.hasExit -or $state.wrapperError -or $state.lastResult -notin @(267009,267011))) { break }
                Start-Sleep -Seconds 2
            } while ([datetime]::UtcNow -lt $deadline)
            if ($state.state -eq 'Running' -or (-not $state.hasExit -and -not $state.wrapperError -and $state.lastResult -in @(267009,267011))) { throw 'TASK_TIMEOUT_OR_NOT_TERMINAL' }
            $out.taskTerminal=$true
            $out.phase='task-results'
            $result=Invoke-Command -Session $guest -ArgumentList $root,$task -ScriptBlock {
                param($root,$task)
                $ErrorActionPreference='Stop'
                $t=Get-ScheduledTask -TaskName $task -TaskPath '\' -ErrorAction Stop
                if ($t.State -eq 'Running') { throw 'TASK_STILL_RUNNING' }
                if (@($t.Actions).Count -ne 1 -or $t.Actions[0].Arguments -cne "-NoProfile -NonInteractive -File `"$root\wrapper.ps1`"") { throw 'TASK_OWNERSHIP_DRIFT' }
                $r=[ordered]@{exitCode=$null; stdout=$null; stderr=$null; wrapperError=$null; serviceAbsent=(-not [bool](Get-CimInstance Win32_Service -Filter "Name='KermariaVpnTcpIngress'" -ErrorAction Stop))}
                foreach ($pair in @(@('stdout','stdout.txt'),@('stderr','stderr.txt'),@('wrapperError','wrapper-error.txt'))) {
                    $p=Join-Path $root $pair[1]
                    if (Test-Path -LiteralPath $p) { if ((Get-Item -LiteralPath $p).Length -gt 1MB) { throw 'RESULT_FILE_TOO_LARGE' }; $r[$pair[0]]=[IO.File]::ReadAllText($p) }
                }
                if (Test-Path -LiteralPath "$root\exit.txt") { $r.exitCode=[int]([IO.File]::ReadAllText("$root\exit.txt")) }
                Unregister-ScheduledTask -TaskName $task -TaskPath '\' -Confirm:$false -ErrorAction Stop
                if (Get-ScheduledTask -TaskName $task -TaskPath '\' -ErrorAction SilentlyContinue) { throw 'TASK_REMOVAL_UNVERIFIED' }
                [pscustomobject]$r
            }
            $out.taskRemoved=$true; $out.serviceAbsent=$result.serviceAbsent; $out.exitCode=$result.exitCode; $out.stdout=$result.stdout; $out.stderr=$result.stderr; $out.wrapperError=$result.wrapperError
            if (-not $result.serviceAbsent) { throw 'INGRESS_SERVICE_REMAINS' }
            if ($null -eq $result.exitCode -or $result.exitCode -ne 0) { throw 'RUNNER_FAILED_OR_WRAPPER_FAILED' }
            $out.phase='complete'
        } catch { $out.error=$_.Exception.Message }
        finally {
            if ($guest -and $taskAttempted -and -not $out.taskRemoved) {
                try {
                    $cleanup=Invoke-Command -Session $guest -ArgumentList $task,$root -ScriptBlock {
                        param($task,$root)
                        $ErrorActionPreference='Stop'
                        $t=Get-ScheduledTask -TaskName $task -TaskPath '\' -ErrorAction SilentlyContinue
                        $removed=$false; $terminal=$false
                        if ($t -and $t.State -ne 'Running' -and @($t.Actions).Count -eq 1 -and $t.Actions[0].Arguments -ceq "-NoProfile -NonInteractive -File `"$root\wrapper.ps1`"") {
                            $info=Get-ScheduledTaskInfo -TaskName $task -TaskPath '\' -ErrorAction Stop
                            if ($info.LastTaskResult -notin @(267009,267011)) {
                                $terminal=$true
                                Unregister-ScheduledTask -TaskName $task -TaskPath '\' -Confirm:$false -ErrorAction Stop
                                $removed=-not [bool](Get-ScheduledTask -TaskName $task -TaskPath '\' -ErrorAction SilentlyContinue)
                            }
                        }
                        [pscustomobject]@{terminal=$terminal; removed=$removed; serviceAbsent=(-not [bool](Get-CimInstance Win32_Service -Filter "Name='KermariaVpnTcpIngress'" -ErrorAction Stop))}
                    }
                    $out.taskTerminal=$cleanup.terminal; $out.taskRemoved=$cleanup.removed; $out.serviceAbsent=$cleanup.serviceAbsent
                } catch { $out.cleanupError='TASK_OR_SERVICE_STATE_UNVERIFIED' }
            }
            if ($guest) { Remove-PSSession $guest -ErrorAction SilentlyContinue }
            if ($startAttempted) {
                try {
                    $vm=Get-VM -Id $vmId; $nic=@(Get-VMNetworkAdapter -VM $vm)
                    if ($env:COMPUTERNAME -cne 'KERMARIA-SRV-01' -or [guid](Get-CimInstance Win32_ComputerSystemProduct).UUID -ne [guid]'4c4c4544-004c-4e10-8053-b7c04f563333' -or $vm.Name -cne 'KVP-SPEED8-CLIENT-20261110' -or $nic.Count -ne 1 -or $nic[0].SwitchId -ne $switchId -or (Get-VMSwitch -Id $switchId).SwitchType -ne 'Private') { throw 'SHUTDOWN_SCOPE_DRIFT' }
                    $startDeadline=[datetime]::UtcNow.AddSeconds($readySeconds)
                    while ($vm.State -eq 'Starting' -and [datetime]::UtcNow -lt $startDeadline) { Start-Sleep -Seconds 2; $vm=Get-VM -Id $vmId }
                    if ($vm.State -eq 'Running') {
                        $nic=@(Get-VMNetworkAdapter -VM $vm)
                        if ($vm.Name -cne 'KVP-SPEED8-CLIENT-20261110' -or $nic.Count -ne 1 -or $nic[0].SwitchId -ne $switchId -or (Get-VMSwitch -Id $switchId).SwitchType -ne 'Private') { throw 'SHUTDOWN_SCOPE_DRIFT' }
                        $stopJob=Stop-VM -VM $vm -AsJob -Confirm:$false -ErrorAction Stop
                        if (-not (Wait-Job -Job $stopJob -Timeout $shutdownSeconds)) { Stop-Job $stopJob; throw 'GRACEFUL_SHUTDOWN_TIMEOUT' }
                        Receive-Job $stopJob -ErrorAction Stop | Out-Null
                        Remove-Job $stopJob -ErrorAction SilentlyContinue
                    } elseif ($vm.State -ne 'Off') { throw 'SHUTDOWN_STATE_UNEXPECTED' }
                    $state=(Get-VM -Id $vmId).State
                    $out.vmOff=($state -eq 'Off')
                    if (-not $out.vmOff) { throw 'GRACEFUL_SHUTDOWN_TIMEOUT' }
                } catch { $out.cleanupError=(@($out.cleanupError,$_.Exception.Message) | Where-Object { $_ }) -join '; ' }
            }
        }
        [pscustomobject]$out
    }
    $outerTimeout = (2 * $GuestReadyTimeoutSeconds) + $TaskTimeoutSeconds + $ShutdownTimeoutSeconds + 300
    if (-not (Wait-Job -Job $job -Timeout $outerTimeout)) { Stop-Job -Job $job; throw 'REMOTE_JOB_DEADLINE_STATE_UNKNOWN_REVIEW_HOST_AND_GUEST' }
    $result = @(Receive-Job -Job $job -ErrorAction Stop)
    if ($result.Count -ne 1) { throw 'REMOTE_RESULT_INVALID' }
    $report.result=$result[0]
    if ($result[0].error -or $result[0].cleanupError -or -not $result[0].vmOff -or -not $result[0].taskRemoved -or -not $result[0].serviceAbsent) { throw 'REMOTE_RUN_OR_RESTORE_FAILED' }
    $report.status='SUCCESS'; $report.phase='complete'
} catch {
    $report.error=$_.Exception.Message
} finally {
    if ($job) { Remove-Job -Job $job -Force -ErrorAction SilentlyContinue }
    if ($session) { Remove-PSSession -Session $session -ErrorAction SilentlyContinue }
    $credential=$null
    $report.finishedUtc=[datetime]::UtcNow.ToString('o')
    if ($reportFull -and -not (Test-Path -LiteralPath $reportFull)) {
        $json=$report | ConvertTo-Json -Depth 8
        $stream=[IO.File]::Open($reportFull, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        try { $bytes=[Text.UTF8Encoding]::new($false).GetBytes($json); $stream.Write($bytes,0,$bytes.Length) } finally { $stream.Dispose() }
    }
}
if ($report.status -ne 'SUCCESS') { throw "LAB_FAILED phase=$($report.phase) error=$($report.error); inspect report and retained paths" }
