# Pure/injected backend tests. Native code is compiled only; no SCM call occurs.
param([switch]$ResumeProbe)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'WindowsScm.ps1')

$script:Assertions = 0
function Check([bool]$Condition, [string]$Message) {
    $script:Assertions++
    if (-not $Condition) { throw "FAIL: $Message" }
}
function Refuse([scriptblock]$Action, [string]$Reason) {
    $caught = $false
    try { & $Action | Out-Null } catch { $caught = $true }
    Check $caught $Reason
}

$script:Db = @{}
$script:Trace = [Collections.Generic.List[string]]::new()
$script:JournalRecords = [Collections.Generic.List[object]]::new()
$script:Identity = ('a' * 64) + ':12345678:0000000000000001'
$backend = {
    param($Operation,$Parameters)
    $script:Trace.Add("backend:$Operation")
    switch ($Operation) {
        'Get' { return $script:Db[$Parameters.Name] }
        'InspectBinary' { return $script:Identity }
        'Create' {
            if ($script:Db.ContainsKey($Parameters.Name)) { throw 'ERROR_SERVICE_EXISTS' }
            $record = [pscustomobject]@{
                Name=$Parameters.Name; RawImagePath=$Parameters.BinaryPath
                CommandLineSha256=(Get-KvpCommandHash $Parameters.BinaryPath)
                Account='LocalSystem'; State='Stopped'; ServiceType=16; StartType=3
            }
            $script:Db[$Parameters.Name] = $record
            return $record
        }
        'Start' { $script:Db[$Parameters.Name].State = 'Running'; return }
        'Stop' { $script:Db[$Parameters.Name].State = 'Stopped'; return }
        'Delete' { $script:Db.Remove($Parameters.Name); return }
        default { throw 'Unexpected backend operation' }
    }
}
$guard = { param($Operation,$Name,$Metadata) $script:Trace.Add("guard:$Operation"); $true }
$journal = {
    param($Event,$Name,$Metadata)
    $script:Trace.Add("journal:$Event")
    $script:JournalRecords.Add(@{event=$Event; name=$Name; metadata=$Metadata})
    $true
}
$name = 'KermariaVpnServerEngine'
$command = '"C:\Program Files\Kermaria VPN\Server\Engine.exe" --run-service "C:\ProgramData\KermariaVPN\Server\engine.json"'
$hash = Get-KvpCommandHash $command
$new = @{Name=$name; BinaryPath=$command; ExpectedCommandSha256=$hash; Guard=$guard; Journal=$journal; Backend=$backend}
$owned = @{Name=$name; ExpectedCommandSha256=$hash; CreatedByTransaction=$true; Guard=$guard; Journal=$journal; Backend=$backend}

if ($ResumeProbe) {
    # Independent process: caller supplies an authenticated-journal attestation
    # fixture. No CMS authentication is claimed by these adapter contract tests.
    $script:Db[$name]=[pscustomobject]@{Name=$name;RawImagePath=$command;CommandLineSha256=$hash;Account='LocalSystem';State='Stopped';ServiceType=16;StartType=3}
    Refuse { Invoke-KvpOwnedService @owned -Operation Stop } 'New process adopted service from bool alone'
    Refuse { Invoke-KvpOwnedService @owned -Operation Stop -TransactionCreatedJournalVerified:$true } 'Resume accepted without persisted binary identity'
    Refuse { Invoke-KvpOwnedService @owned -Operation Stop -TransactionCreatedJournalVerified:$true -ExpectedBinaryIdentity (('b'*64)+':12345678:0000000000000001') } 'Resume accepted changed binary'
    Refuse { New-KvpServerService @new } 'Resume permits existing-service adoption by Create'
    foreach ($op in @('Start','Stop','Delete')) {
        $null=Invoke-KvpOwnedService @owned -Operation $op -TransactionCreatedJournalVerified:$true -ExpectedBinaryIdentity $script:Identity
    }
    Check ($null -eq $script:Db[$name]) 'New process rollback failed'
    Write-Output "PASS: $script:Assertions resume assertions in separate process; injected SCM only."
    return
}

# Reject every excluded name before even touching the injected backend/guard/journal.
foreach ($badName in @('Spooler','W3SVC','KermariaVpnNativeGateway','KermariaVpnQuicL3Active',
    'KermariaVpnControlApiCandidate','KermariaVpnControlApiProdStandby','KermariaVpnCrlCandidate',
    'KermariaVpnServerEngine-LAB','kermariavpnserverengine','KermariaVpnServerEngine ')) {
    $script:Trace.Clear()
    Refuse { Get-KvpScmRecord -Name $badName -Backend $backend } "Get rejects $badName"
    $arguments = $new.Clone(); $arguments.Name=$badName
    Refuse { New-KvpServerService @arguments } "Create rejects $badName"
    foreach ($op in @('Start','Stop','Delete')) {
        $arguments = $owned.Clone(); $arguments.Name=$badName
        Refuse { Invoke-KvpOwnedService @arguments -Operation $op } "$op rejects $badName"
    }
    Check ($script:Trace.Count -eq 0) 'Rejected name reached a callback or SCM backend'
}
Check ($null -eq (Get-KvpScmRecord -Name $name -Backend $backend)) 'Absent service must return null'

foreach ($path in @('Engine.exe','C:\Program Files\Engine.exe --run','"%ProgramFiles%\Engine.exe"',
    '"\\server\release\Engine.exe"','"C:\release\..\Engine.exe"',('"C:\Engine.exe"' + "`n--run"))) {
    $arguments=$new.Clone(); $arguments.BinaryPath=$path; $arguments.ExpectedCommandSha256=Get-KvpCommandHash $path
    $script:Trace.Clear()
    Refuse { New-KvpServerService @arguments } 'Invalid executable path accepted'
    Check ($script:Trace.Count -eq 0) 'Invalid command reached SCM'
}
$arguments=$new.Clone(); $arguments.ExpectedCommandSha256='0'*64
Refuse { New-KvpServerService @arguments } 'Wrong command hash accepted'
$arguments=$new.Clone(); $arguments.ExpectedCommandSha256='bad'
Refuse { New-KvpServerService @arguments } 'Malformed hash accepted'

# A caller boolean cannot adopt a service, even one with the right command line.
$script:Db[$name]=[pscustomobject]@{Name=$name;RawImagePath=$command;CommandLineSha256=$hash;Account='LocalSystem';State='Stopped';ServiceType=16;StartType=3}
Refuse { New-KvpServerService @new } 'Existing service adopted'
foreach ($op in @('Start','Stop','Delete')) { Refuse { Invoke-KvpOwnedService @owned -Operation $op } 'Caller bool accepted without creation proof' }
$script:Db.Clear()

foreach ($rejectingGuard in @({$false},{},{throw 'guard denied'},{'true'})) {
    $script:Trace.Clear(); $arguments=$new.Clone(); $arguments.Guard=$rejectingGuard
    Refuse { New-KvpServerService @arguments } 'Unacknowledged guard accepted'
    Check (-not $script:Trace.Contains('backend:Create')) 'Guard denial mutated SCM'
    Check (-not $script:Trace.Contains('journal:create_intent')) 'Guard denial reached intent'
}
foreach ($rejectingJournal in @({$false},{},{throw 'disk full'},{'true'})) {
    $script:Trace.Clear(); $arguments=$new.Clone(); $arguments.Journal=$rejectingJournal
    Refuse { New-KvpServerService @arguments } 'Non-durable intent accepted'
    Check (-not $script:Trace.Contains('backend:Create')) 'Failed intent mutated SCM'
}

$arguments=$new.Clone(); $arguments.Guard=$null
Refuse { New-KvpServerService @arguments } 'Null guard accepted'
$arguments=$new.Clone(); $arguments.Journal=$null
Refuse { New-KvpServerService @arguments } 'Null journal accepted'

# A race after the absent preflight must not open/adopt the new service.
$arguments=$new.Clone()
$arguments.Journal={
    param($Event,$Name,$Metadata)
    $script:Db[$Name]=[pscustomobject]@{Name=$Name;RawImagePath=$command;CommandLineSha256=$hash;Account='LocalSystem';State='Stopped';ServiceType=16;StartType=3}
    $true
}
$script:Trace.Clear()
Refuse { New-KvpServerService @arguments } 'Service appearing after intent was adopted'
Check (-not $script:Trace.Contains('backend:Create')) 'Create called after service appeared'
$script:Db.Clear()

# Successful creation must be Manual/LocalSystem and ordered guard -> intent -> SCM -> created.
$script:Trace.Clear()
$result=New-KvpServerService @new
Check ($result.state -ceq 'Stopped' -and $result.account -ceq 'LocalSystem' -and $result.commandLineSha256 -ceq $hash) 'Creation result contract'
Check ($script:Db[$name].StartType -eq 3 -and $script:Db[$name].ServiceType -eq 16) 'Manual own-process service required'
Check ($script:Trace.IndexOf('guard:Create') -lt $script:Trace.IndexOf('journal:create_intent')) 'Guard must precede intent'
Check ($script:Trace.IndexOf('journal:create_intent') -lt $script:Trace.IndexOf('backend:Create')) 'Intent must precede create'
Check ($script:Trace.IndexOf('backend:Create') -lt $script:Trace.IndexOf('journal:created')) 'Created must follow successful create'
Refuse { New-KvpServerService @new } 'Duplicate creation accepted'

$arguments=$owned.Clone(); $arguments.CreatedByTransaction=$false
$script:Trace.Clear(); Refuse { Invoke-KvpOwnedService @arguments -Operation Start } 'False transaction flag accepted'
Check ($script:Trace.Count -eq 0) 'False transaction flag reached SCM'
$arguments=$owned.Clone(); $arguments.ExpectedCommandSha256='0'*64
Refuse { Invoke-KvpOwnedService @arguments -Operation Delete } 'Wrong ownership command accepted'
$arguments=$owned.Clone(); $arguments.Backend={param($Operation,$Parameters) & $backend $Operation $Parameters}
Refuse { Invoke-KvpOwnedService @arguments -Operation Stop } 'Different backend reused creation ownership'

foreach ($field in @('Account','CommandLineSha256','RawImagePath','StartType','ServiceType')) {
    $old=$script:Db[$name].$field
    $script:Db[$name].$field = switch ($field) {
        'Account' {'NetworkService'} 'CommandLineSha256' {'0'*64} 'RawImagePath' {$command+' '}
        'StartType' {2} 'ServiceType' {32}
    }
    foreach ($op in @('Start','Stop','Delete')) {
        $script:Trace.Clear()
        Refuse { Invoke-KvpOwnedService @owned -Operation $op } "Tampered $field accepted by $op"
        Check (-not $script:Trace.Contains("backend:$op")) 'Tampered service mutated'
    }
    $script:Db[$name].$field=$old
}
$originalIdentity=$script:Identity; $script:Identity=('b'*64)+':12345678:0000000000000001'
Refuse { Invoke-KvpOwnedService @owned -Operation Stop } 'Changed executable hash accepted'
$script:Identity=('a'*64)+':12345678:0000000000000002'
Refuse { Invoke-KvpOwnedService @owned -Operation Delete } 'Replacement file identity accepted'
$script:Identity=$originalIdentity

# A guard or journal can fail after creation: no start/stop/delete is allowed.
foreach ($op in @('Start','Stop','Delete')) {
    $arguments=$owned.Clone(); $arguments.Guard={$false}; $script:Trace.Clear()
    Refuse { Invoke-KvpOwnedService @arguments -Operation $op } 'Mutation ignored guard failure'
    Check (-not $script:Trace.Contains("backend:$op")) 'Guard failure mutated SCM'
    $arguments=$owned.Clone(); $arguments.Journal={$false}; $script:Trace.Clear()
    Refuse { Invoke-KvpOwnedService @arguments -Operation $op } 'Mutation ignored journal failure'
    Check (-not $script:Trace.Contains("backend:$op")) 'Intent failure mutated SCM'
}
foreach ($lowercaseOperation in @('start','stop')) {
    # ValidateSet is case insensitive; the native backend must receive canonical names.
    $null=Invoke-KvpOwnedService @owned -Operation $lowercaseOperation
}

# Changing the service during the durable-intent callback must be detected again.
$arguments=$owned.Clone(); $arguments.Journal={param($Event,$Name,$Metadata) $script:Db[$Name].Account='NetworkService'; $true}
Refuse { Invoke-KvpOwnedService @arguments -Operation Start } 'Post-intent ownership race accepted'
$script:Db[$name].Account='LocalSystem'

foreach ($op in @('Start','Stop','Delete')) {
    $script:Trace.Clear()
    $null=Invoke-KvpOwnedService @owned -Operation $op
    $intent=$op.ToLowerInvariant()+'_intent'
    Check ($script:Trace.IndexOf("guard:$op") -lt $script:Trace.IndexOf("journal:$intent")) 'Guard order for owned action'
    Check ($script:Trace.IndexOf("journal:$intent") -lt $script:Trace.IndexOf("backend:$op")) 'Intent order for owned action'
    if ($op -eq 'Start') {
        Refuse { Invoke-KvpOwnedService @owned -Operation Delete } 'Running service deleted'
    }
}
Check ($null -eq (Get-KvpScmRecord -Name $name -Backend $backend)) 'Deleted service still present'
Refuse { Invoke-KvpOwnedService @owned -Operation Stop } 'Deleted creation proof reused'

# Failed created-journal write leaves an ambiguous service, never owned/adopted.
$arguments=$new.Clone(); $arguments.Journal={param($Event,$Name,$Metadata) $Event -cne 'created'}
Refuse { New-KvpServerService @arguments } 'Created-journal failure ignored'
Check ($script:Db.ContainsKey($name)) 'Adapter attempted automatic rollback of ambiguous service'
Refuse { Invoke-KvpOwnedService @owned -Operation Delete } 'Ambiguous creation adopted'
Refuse { Invoke-KvpOwnedService @owned -Operation Delete -TransactionCreatedJournalVerified:$true -ExpectedBinaryIdentity $script:Identity } 'Persistent attestation overrode unconfirmed creation'
$script:Db.Clear()
Refuse { New-KvpServerService @new } 'Unconfirmed creation silently retried after external disappearance'

# Other two allowlisted names use the same ownership protocol, not environment names.
foreach ($other in @('KermariaVpnServerManagement','KermariaVpnServerCrl')) {
    $arguments=$new.Clone(); $arguments.Name=$other
    $null=New-KvpServerService @arguments
    $arguments=$owned.Clone(); $arguments.Name=$other
    $null=Invoke-KvpOwnedService @arguments -Operation Delete
}
$serialized=$script:JournalRecords | ConvertTo-Json -Depth 5
Check (-not $serialized.Contains('Program Files') -and -not $serialized.Contains('--run-service') -and -not $serialized.Contains('engine.json')) 'Raw command/paths leaked into journal'
Check ($serialized.Contains($hash)) 'Journal missing command hash'

$powershell = (Get-Process -Id $PID).Path
& $powershell -NoLogo -NoProfile -NonInteractive -File $PSCommandPath -ResumeProbe
Check ($LASTEXITCODE -eq 0) 'Separate-process resume tests failed'
Initialize-KvpNativeScm # compile P/Invoke implementation, do NOT invoke it
Check ($null -ne ('Kermaria.Install.NativeScm' -as [type])) 'Native implementation did not compile'
Write-Output "PASS: $script:Assertions assertions; injected SCM only; native adapter compiled; zero native SCM calls."
