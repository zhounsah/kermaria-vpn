[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$FixtureZip,
    [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$FixtureSha256,
    [Parameter(Mandatory)][guid]$RunId,
    [Parameter(Mandatory)][string]$ClientCredentialPath,
    [Parameter(Mandatory)][string]$GatewaySecretPath,
    [Parameter(Mandatory)][string]$ReportPath,
    [guid]$PreviousFailedRunId = [guid]::Empty,
    [switch]$ProductManagement,
    [switch]$ConfigurationAuthority,
    [switch]$AuthorityPartition
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($ConfigurationAuthority -and $AuthorityPartition) { throw 'Authority modes are mutually exclusive' }
if ($ConfigurationAuthority -or $AuthorityPartition) { $ProductManagement = $true }
if ($RunId -eq [guid]::Empty) { throw 'Run ID required' }
if ($RunId -eq $PreviousFailedRunId) { throw 'Previous failed run must have a different ID' }
$reportFile = [IO.Path]::GetFullPath($ReportPath)
if ((Test-Path -LiteralPath $reportFile) -or !(Test-Path -LiteralPath (Split-Path -Parent $reportFile) -PathType Container)) { throw 'A new report path in an existing directory is required' }
$zip = Get-Item -LiteralPath $FixtureZip
if ($zip.PSIsContainer -or $zip.Attributes.HasFlag([IO.FileAttributes]::ReparsePoint) -or $zip.Length -gt 128MB -or
    (Get-FileHash -LiteralPath $zip.FullName).Hash -ine $FixtureSha256) { throw 'Invalid fixture archive' }
Add-Type -AssemblyName System.IO.Compression.FileSystem
$expectedEntries = @('VipHandoffLab.exe')
if ($ProductManagement) { $expectedEntries += 'app/Kermaria.ControlApi.exe' }
$archive = [IO.Compression.ZipFile]::OpenRead($zip.FullName)
try {
    if ($archive.Entries.Count -ne $expectedEntries.Count) { throw 'Unexpected fixture archive membership' }
    foreach ($expected in $expectedEntries) {
        $entries=@($archive.Entries | Where-Object FullName -CEQ $expected)
        if ($entries.Count -ne 1 -or $entries[0].Length -lt 1 -or $entries[0].Length -gt 160MB -or
            (($entries[0].ExternalAttributes -shr 16 -band 0xF000) -eq 0xA000)) {
            throw 'Expected bounded, regular fixture executables'
        }
    }
} finally { $archive.Dispose() }

function ProtectedCredentialPath([string]$Path) {
    $file = Get-Item -LiteralPath $Path
    $trusted = @([Security.Principal.WindowsIdentity]::GetCurrent().User.Value, 'S-1-5-18', 'S-1-5-32-544')
    $acl = Get-Acl -LiteralPath $file.FullName
    if ($file.PSIsContainer -or $file.Attributes.HasFlag([IO.FileAttributes]::ReparsePoint) -or
        $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted -or
        @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) |
            Where-Object { $_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin $trusted }).Count) {
        throw 'Protected lab credential file required'
    }
    return $file.FullName
}

$client = Import-Clixml -LiteralPath (ProtectedCredentialPath $ClientCredentialPath)
if ($client -isnot [pscredential]) { throw 'Client PSCredential required' }
$gateway = [pscredential]::new('.\Administrateur', (ConvertTo-SecureString ([IO.File]::ReadAllText((ProtectedCredentialPath $GatewaySecretPath)).Trim()) -AsPlainText -Force))
$id = $RunId.ToString('D')
$hostRoot = "C:\LAB_ONLY\KVP-VIP-TRANSFER-$id"
$result = [ordered]@{ scope='LAB_ONLY_TWO_WINDOWS_GUESTS'; runId=$id; sha256=$FixtureSha256.ToUpperInvariant();
    mode=$(if ($AuthorityPartition) { 'product-authority-partition-scm' } elseif ($ConfigurationAuthority) { 'product-configuration-scm' } elseif ($ProductManagement) { 'product-management-scm' } else { 'component' });
    previousFailedRunId=$(if ($PreviousFailedRunId -ne [guid]::Empty) { $PreviousFailedRunId.ToString('D') });
    startedUtc=[DateTimeOffset]::UtcNow.ToString('o'); finishedUtc=$null; status='FAILED'; error=$null; observation=$null; recovery=$null }
$session = $null
$job = $null
try {
    $session = New-PSSession -ComputerName 'KERMARIA-SRV-01.home.bzh' -ErrorAction Stop
    Invoke-Command -Session $session -ArgumentList $hostRoot -ScriptBlock {
        param($path)
        $ErrorActionPreference='Stop'
        if ($env:COMPUTERNAME -cne 'KERMARIA-SRV-01' -or [guid](Get-CimInstance Win32_ComputerSystemProduct).UUID -ne [guid]'4c4c4544-004c-4e10-8053-b7c04f563333') { throw 'HOST_MISMATCH' }
        if ((Get-Item -LiteralPath 'C:\LAB_ONLY').Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'HOST_STAGE_REDIRECTED' }
        if (Test-Path -LiteralPath $path) { throw 'HOST_STAGE_EXISTS' }
        [IO.Directory]::CreateDirectory($path) | Out-Null
        & icacls.exe $path /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
        if ($LASTEXITCODE) { throw 'HOST_STAGE_ACL_FAILED' }
    }
    Copy-Item -LiteralPath $zip.FullName -Destination "$hostRoot\fixture.zip" -ToSession $session
    $runFixture = {
        param([pscredential]$client,[pscredential]$gateway,[string]$run,[string]$hostRoot,[string]$sha,[guid]$previousRun,[bool]$recoverOnly,[bool]$management,[bool]$configuration,[bool]$partition)
        $ErrorActionPreference='Stop'
        $swid=[guid]'610823e6-33aa-49dd-9772-bb9251439b64'
        $root="C:\LAB_ONLY\KVP-VIP-HANDOFF-$run"
        $task="KVP-VipHandoff-$run"
        $rules=@("KVP-VipProof-$run","KVP-VipRelay-$run","KVP-VipIsolation-$run")
        $spec = @(
            @{node='a';name='KVP-SPEED8-CLIENT-20261110';id='d65dce9c-1f70-4285-b57d-f2cbeb847b72';computer='KVP-SPEED8-CLI';uuid='ad8b4d49-9fc3-420a-885f-636d2980675c';credential=$client;ip='198.18.90.2';peer='198.18.90.1';peerData='192.0.2.12'},
            @{node='b';name='KVP-NATIVE-WIN-GW-20261110';id='453abdbd-cfe2-4d26-8db5-ba168b248606';computer='KVP-WIN-GW';uuid='2d11909a-9584-46b7-9903-40ec3dc5bb72';credential=$gateway;ip='198.18.90.1';peer='198.18.90.2';peerData='192.0.2.11'}
        )
        $sessions=@{}; $booted=@{}; $taskPrepared=@{}; $lastCommand=@{}; $stopRequested=@{}
        $out=[ordered]@{ phase='preflight'; success=$false; error=$null; topology=@{}; steps=@(); postflight=@{}; isolation=@{}; proofListeners=@(); guestConnectErrors=@() }
        function VmFor($entry) {
            $vm=Get-VM -Id $entry.id
            $nic=@(Get-VMNetworkAdapter -VM $vm)
            $switch=Get-VMSwitch -Id $swid
            if ($vm.Name -cne $entry.name -or $nic.Count -ne 1 -or $nic[0].SwitchId -ne $swid -or
                $switch.Name -cne 'KVP-SPEED8' -or $switch.SwitchType -ne 'Private') { throw 'VM_SCOPE_MISMATCH' }
            return $vm
        }
        function WaitGuestReady($entry,[int]$limit=150) {
            $deadline=[DateTimeOffset]::UtcNow.AddSeconds($limit)
            do {
                $vm=VmFor $entry
                if ($vm.State -eq 'Running' -and [string]$vm.Heartbeat -like 'Ok*') { return $vm }
                Start-Sleep -Seconds 2
            } while ([DateTimeOffset]::UtcNow -lt $deadline)
            throw 'HEARTBEAT_TIMEOUT'
        }
        function ConnectGuest($entry,$vm) {
            for ($attempt=1; $attempt -le 3; $attempt++) {
                $guest=$null
                try {
                    $guest=New-PSSession -VMId $vm.Id -Credential $entry.credential -ErrorAction Stop
                    $identity=Invoke-Command -Session $guest -ScriptBlock {
                        [pscustomobject]@{computer=$env:COMPUTERNAME;uuid=(Get-CimInstance Win32_ComputerSystemProduct -ErrorAction Stop).UUID}
                    }
                    if ($identity.computer -cne $entry.computer -or !$identity.uuid -or [guid]$identity.uuid -ne [guid]$entry.uuid) {
                        throw 'GUEST_MISMATCH'
                    }
                    return $guest
                } catch {
                    if ($guest) { Remove-PSSession $guest -ErrorAction SilentlyContinue }
                    $reason=$_.Exception.Message
                    $out.guestConnectErrors+=[pscustomobject]@{node=$entry.node; attempt=$attempt; exception=$_.Exception.GetType().Name; id=$_.FullyQualifiedErrorId}
                    if ($reason -match '(?i)access is denied|logon failure|incorrect (user|password)|credential|authenti[cf]ication|identifiants|acc[eè]s refus|mot de passe') { throw }
                    if ($attempt -eq 3 -or $reason -notmatch '(?i)remote session might have ended|remoting session might have ended|session . distance a peut-.tre pris fin|not yet ready|timed? ?out|timeout|n.est pas disponible') { throw }
                    $vm=WaitGuestReady $entry
                    Start-Sleep -Seconds 3
                }
            }
        }
        function ReadFixtureFile($node,$leaf,[int]$waitSeconds=75) {
            $deadline=[DateTimeOffset]::UtcNow.AddSeconds($waitSeconds)
            do {
                $data=Invoke-Command -Session $sessions[$node] -ArgumentList $root,$leaf -ScriptBlock {
                    param($directory,$name)
                    $file=Join-Path $directory $name
                    if (Test-Path -LiteralPath $file -PathType Leaf) {
                        if ((Get-Item -LiteralPath $file).Length -gt 65536) { throw 'FIXTURE_FILE_TOO_LARGE' }
                        return [IO.File]::ReadAllText($file)
                    }
                    $exit=Join-Path $directory 'exit.txt'
                    if (Test-Path -LiteralPath $exit -PathType Leaf) { throw 'FIXTURE_EXITED_EARLY' }
                    return $null
                }
                if ($null -ne $data -and $data.Length -gt 0) { return [string]$data }
                Start-Sleep -Milliseconds 500
            } while ([DateTimeOffset]::UtcNow -lt $deadline)
            throw "FIXTURE_WAIT_TIMEOUT_$node"
        }
        function WriteFixtureFile($node,$leaf,$value) {
            Invoke-Command -Session $sessions[$node] -ArgumentList $root,$leaf,$value -ScriptBlock {
                param($directory,$name,$body)
                if ($name -notmatch '^(peer-public\.json|command-[1-9]\d*\.txt)$' -or $body.Length -gt 65536) { throw 'FIXTURE_WRITE_INVALID' }
                $target=Join-Path $directory $name
                $tmp="$target.pending"
                if ((Test-Path -LiteralPath $target) -or (Test-Path -LiteralPath $tmp)) { throw 'FIXTURE_WRITE_EXISTS' }
                [IO.File]::WriteAllText($tmp,$body,[Text.UTF8Encoding]::new($false))
                [IO.File]::Move($tmp,$target)
            }
        }
        function Step($node,[int]$number,$command) {
            WriteFixtureFile $node "command-$number.txt" $command
            $lastCommand[$node]=$number
            if ($command -eq 'stop') { $stopRequested[$node]=$true }
            $reply=ReadFixtureFile $node "result-$number.json" | ConvertFrom-Json
            $out.steps+= [pscustomobject]@{node=$node;number=$number;command=$command;result=$reply}
            if (!$reply.ok -or $reply.node -cne $node -or [string]$reply.run -ine $run -or
                $reply.sequence -ne $number -or $reply.command -cne $command) { throw "FIXTURE_STEP_FAILED_$node`_$number" }
        }
        $isolationOperation = {
            param($operation,$name,$id,$control,$peer,$alias,$interface)
            $ErrorActionPreference='Stop'
            function FindScopedRules($store) { Get-NetFirewallRule -PolicyStore $store | Where-Object Name -CEQ $name }
            $persistent=@(FindScopedRules PersistentStore)
            $active=@(FindScopedRules ActiveStore)
            if ($persistent.Count -gt 1 -or $active.Count -gt 1) { throw 'ISOLATION_RULE_AMBIGUOUS' }
            if ($operation -eq 'remove' -and !$persistent.Count -and !$active.Count) {
                return [pscustomobject]@{operation=$operation; removed=$true; persistentAbsent=$true; activeAbsent=$true}
            }
            if ($operation -ne 'check') {
                $adapters=@(Get-NetAdapter -Physical)
                if ($adapters.Count -ne 1) { throw 'ISOLATION_INTERFACE_DRIFT' }
                $adapter=$adapters[0]
                if (($alias -and $adapter.Name -cne $alias) -or
                    ([guid]$interface -ne [guid]::Empty -and [guid]$adapter.InterfaceGuid -ne [guid]$interface) -or $adapter.Status -ne 'Up' -or
                    @(Get-NetIPAddress -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4 | Where-Object { $_.IPAddress -ceq $control -and $_.PrefixLength -eq 30 }).Count -ne 1) { throw 'ISOLATION_INTERFACE_DRIFT' }
                $alias=$adapter.Name
                $interface=$adapter.InterfaceGuid
            }
            function VerifyIsolationScope($rule) {
                $port=@($rule | Get-NetFirewallPortFilter)
                $address=@($rule | Get-NetFirewallAddressFilter)
                $iface=@($rule | Get-NetFirewallInterfaceFilter)
                if ($port.Count -ne 1 -or $address.Count -ne 1 -or $iface.Count -ne 1) { throw 'ISOLATION_RULE_FILTERS_MISMATCH' }
                $local=@($address[0].LocalAddress | ForEach-Object { ([string]$_) -replace '/32$','' })
                $remote=@($address[0].RemoteAddress | ForEach-Object { ([string]$_) -replace '/32$','' })
                if ($rule.Name -cne $name -or $rule.Description -cne $id -or $rule.Direction -ne 'Inbound' -or
                    $rule.Action -ne 'Block' -or $rule.Enabled -ne 'True' -or [string]$rule.Profile -ne 'Any' -or
                    [string]$port[0].Protocol -notin @('TCP','6') -or [string]$port[0].LocalPort -cne '49473' -or
                    [string]$port[0].RemotePort -ne 'Any' -or
                    $local.Count -ne 1 -or $local[0] -cne $control -or $remote.Count -ne 1 -or $remote[0] -cne $peer -or
                    @($iface[0].InterfaceAlias).Count -ne 1 -or $iface[0].InterfaceAlias -cne $alias) { throw 'ISOLATION_RULE_PROPERTIES_MISMATCH' }
                [pscustomobject]@{operation=$operation; name=$rule.Name; description=$rule.Description; direction=[string]$rule.Direction; action=[string]$rule.Action; enabled=[string]$rule.Enabled; profile=[string]$rule.Profile; protocol=[string]$port[0].Protocol; localPort=[string]$port[0].LocalPort; localAddress=$local[0]; remoteAddress=$remote[0]; interfaceAlias=$alias; interfaceGuid=[string]$interface}
            }
            if ($operation -eq 'check' -or $operation -eq 'create') {
                if ($persistent.Count -or $active.Count) { throw 'ISOLATION_RULE_COLLISION' }
                if ($operation -eq 'check') { return [pscustomobject]@{operation=$operation; absent=$true} }
                New-NetFirewallRule -PolicyStore PersistentStore -Name $name -DisplayName $name -Description $id -Direction Inbound -Action Block -Enabled True -Protocol TCP -LocalPort 49473 -LocalAddress $control -RemoteAddress $peer -InterfaceAlias $alias -Profile Any | Out-Null
                $persistent=@(FindScopedRules PersistentStore)
                $active=@(FindScopedRules ActiveStore)
            }
            if ($operation -eq 'remove') {
                if ($active.Count -and !$persistent.Count) { throw 'ISOLATION_RULE_STORE_DRIFT' }
                foreach ($rule in @($persistent) + @($active)) { VerifyIsolationScope $rule | Out-Null }
                if ($persistent.Count) { $persistent[0] | Remove-NetFirewallRule }
                $deadline=[DateTimeOffset]::UtcNow.AddSeconds(5)
                do {
                    $remainingPersistent=@(FindScopedRules PersistentStore)
                    $remainingActive=@(FindScopedRules ActiveStore)
                    if (!$remainingPersistent.Count -and !$remainingActive.Count) {
                        return [pscustomobject]@{operation=$operation; removed=$true; persistentAbsent=$true; activeAbsent=$true}
                    }
                    Start-Sleep -Milliseconds 250
                } while ([DateTimeOffset]::UtcNow -lt $deadline)
                throw 'ISOLATION_RULE_REMOVE_FAILED'
            }
            if ($persistent.Count -ne 1 -or $active.Count -ne 1) { throw 'ISOLATION_RULE_STORE_MISMATCH' }
            VerifyIsolationScope $persistent[0] | Out-Null
            VerifyIsolationScope $active[0] | Select-Object *,@{n='persistentPresent';e={$true}},@{n='activePresent';e={$true}}
        }
        function IsolationRule($entry,$operation) {
            $node=$entry.node
            $topology=$out.topology[$node]
            if (!$sessions[$node] -or !$topology) { throw 'ISOLATION_OBSERVATION_UNAVAILABLE' }
            if ($operation -eq 'create') { [IO.File]::WriteAllText("$hostRoot\isolation-$node",$run) }
            $observation=Invoke-Command -Session $sessions[$node] -ArgumentList $operation,$rules[2],$run,$entry.ip,$entry.peer,$topology.alias,$topology.interface -ScriptBlock $isolationOperation
            if ($operation -eq 'remove' -and $observation.removed) { [IO.File]::WriteAllText("$hostRoot\isolation-removed-$node",$run) }
            if (!$out.isolation.ContainsKey($node)) { $out.isolation[$node]=@() }
            $out.isolation[$node]+= $observation
        }
        function ObserveProofListeners($phase,[int]$pidA,[int]$pidB) {
            foreach ($entry in $spec) {
                $expectedPid=if ($entry.node -eq 'a') { $pidA } else { $pidB }
                $probe=Invoke-Command -Session $sessions[$entry.node] -ArgumentList $entry.ip,$root,$expectedPid -ScriptBlock {
                    param($control,$directory,$expectedPid)
                    $service=Get-CimInstance Win32_Service -Filter "Name='KermariaVpnServerManagement'"
                    $listeners=@(Get-NetTCPConnection -LocalAddress $control -LocalPort 49473 -State Listen -ErrorAction SilentlyContinue)
                    $command='"{0}\app\Kermaria.ControlApi.exe" --windows-service true --data-dir "{0}\product-data" --management-url http://127.0.0.1:49477' -f $directory
                    if ($service.State -ne 'Running' -or $service.PathName -cne $command -or $service.ProcessId -ne $expectedPid -or
                        $listeners.Count -ne 1 -or $listeners[0].OwningProcess -ne $expectedPid) { throw 'SCM_PROOF_LISTENER_MISMATCH' }
                    [pscustomobject]@{localAddress=$control;localPort=49473;owningProcess=$expectedPid;state='Listen';observedUtc=[DateTimeOffset]::UtcNow.ToString('o')}
                }
                $out.proofListeners+=[pscustomobject]@{phase=$phase;node=$entry.node;listener=$probe}
            }
        }
        function ObserveNeighbor($node,$expectedMac) {
            $index=$out.topology[$node].index
            $neighbor=Invoke-Command -Session $sessions[$node] -ArgumentList $index -ScriptBlock {
                param($index)
                $entry=Get-NetNeighbor -AddressFamily IPv4 -InterfaceIndex $index -IPAddress '192.0.2.23' -ErrorAction Stop |
                    Select-Object -First 1
                if ($entry) {
                    [pscustomobject]@{IPAddress=$entry.IPAddress;LinkLayerAddress=$entry.LinkLayerAddress;State=[string]$entry.State}
                }
            }
            if (!$neighbor -or ($neighbor.LinkLayerAddress -replace '[:-]') -ine ($expectedMac -replace '[:-]')) {
                throw "VIP_NEIGHBOR_MISMATCH_$node"
            }
            return $neighbor
        }
        try {
            if ($env:COMPUTERNAME -cne 'KERMARIA-SRV-01' -or [guid](Get-CimInstance Win32_ComputerSystemProduct).UUID -ne [guid]'4c4c4544-004c-4e10-8053-b7c04f563333') { throw 'HOST_MISMATCH' }
            if ((Get-FileHash -LiteralPath "$hostRoot\fixture.zip").Hash -ine $sha) { throw 'HOST_ARCHIVE_HASH_MISMATCH' }
            if ($recoverOnly) {
                $out.phase='timeout-recovery'
                foreach ($entry in $spec) {
                    $node=$entry.node
                    $bootMarker="$hostRoot\boot-$node"
                    if (!(Test-Path -LiteralPath $bootMarker -PathType Leaf) -or (Test-Path -LiteralPath "$hostRoot\restored-$node" -PathType Leaf)) { continue }
                    $guest=$null
                    try {
                        $vm=VmFor $entry
                        if ([IO.File]::ReadAllText($bootMarker) -cne $vm.Id.ToString('D')) { throw 'RECOVERY_BOOT_MARKER_MISMATCH' }
                        if ($vm.State -eq 'Off') {
                            $pendingIsolation=$partition -and (Test-Path -LiteralPath "$hostRoot\isolation-$node" -PathType Leaf) -and
                                !(Test-Path -LiteralPath "$hostRoot\isolation-removed-$node" -PathType Leaf)
                            if (!$pendingIsolation) { continue }
                            if ([IO.File]::ReadAllText("$hostRoot\isolation-$node") -cne $run) { throw 'ISOLATION_MARKER_MISMATCH' }
                            if (@(Get-VMSnapshot -VM $vm).Count -lt 1) { throw 'RECOVERY_CHECKPOINT_MISSING' }
                            $booted[$node]=$true
                            Start-VM -VM $vm | Out-Null
                            $vm=WaitGuestReady $entry
                        }
                        $booted[$node]=$true
                        if ($vm.State -ne 'Running' -or [string]$vm.Heartbeat -notlike 'Ok*') { throw 'RECOVERY_GUEST_NOT_READY' }
                        $guest=ConnectGuest $entry $vm
                        $progress=Invoke-Command -Session $guest -ArgumentList $entry.computer,$entry.uuid,$root -ScriptBlock {
                            param($name,$uuid,$directory)
                            if ($env:COMPUTERNAME -cne $name -or [guid](Get-CimInstance Win32_ComputerSystemProduct).UUID -ne [guid]$uuid) { throw 'GUEST_MISMATCH' }
                            if (!(Test-Path -LiteralPath $directory -PathType Container)) { return $null }
                            if ((Get-Item -LiteralPath $directory).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'GUEST_STAGE_REDIRECTED' }
                            $last=0
                            foreach ($file in Get-ChildItem -LiteralPath $directory -File -Filter 'command-*.txt') {
                                if ($file.Name -match '^command-([1-9]\d{0,2})\.txt$') { $last=[Math]::Max($last,[int]$Matches[1]) }
                            }
                            [pscustomobject]@{last=$last;stopping=($last -gt 0 -and [IO.File]::ReadAllText("$directory\command-$last.txt") -ceq 'stop')}
                        }
                        $sessions[$node]=$guest
                        if ($progress) {
                            $taskPrepared[$node]=$true
                            $lastCommand[$node]=$progress.last
                            $stopRequested[$node]=$progress.stopping
                        }
                    } catch {
                        if ($guest -and !$sessions[$node]) { Remove-PSSession $guest -ErrorAction SilentlyContinue }
                        if (!$out.error) { $out.error="Recovery ${node} - $($_.Exception.Message)" }
                    }
                }
                throw 'WATCHDOG_RECOVERY_ONLY'
            }
            foreach ($entry in $spec) {
                $vm=VmFor $entry
                if ($vm.State -ne 'Off' -or @(Get-VMSnapshot -VM $vm).Count -lt 1) { throw 'INITIAL_VM_STATE_MISMATCH' }
            }
            foreach ($entry in $spec) {
                $vm=VmFor $entry
                if ($vm.State -ne 'Off') { throw 'VM_STATE_DRIFT' }
                [IO.File]::WriteAllText("$hostRoot\boot-$($entry.node)",$vm.Id.ToString('D'))
                $booted[$entry.node]=$true
                Start-VM -VM $vm | Out-Null
            }
            $out.phase='guest-preflight'
            foreach ($entry in $spec) {
                $vm=WaitGuestReady $entry
                $guest=ConnectGuest $entry $vm
                $sessions[$entry.node]=$guest
                $out.topology[$entry.node]=Invoke-Command -Session $guest -ArgumentList $entry.computer,$entry.uuid,$entry.ip,$root,$task,$rules[0],$rules[1],$rules[2],$previousRun,$entry.node,$management -ScriptBlock {
                    param($name,$uuid,$existingIp,$directory,$task,$proofRule,$relayRule,$isolationRule,[guid]$previousRun,$node,[bool]$management)
                    $ErrorActionPreference='Stop'
                    if ($env:COMPUTERNAME -cne $name -or [guid](Get-CimInstance Win32_ComputerSystemProduct).UUID -ne [guid]$uuid) { throw 'GUEST_MISMATCH' }
                    $adapter=@(Get-NetAdapter -Physical)
                    if ($adapter.Count -ne 1 -or $adapter[0].Status -ne 'Up' -or
                        @(Get-NetRoute | Where-Object DestinationPrefix -in @('0.0.0.0/0','::/0')).Count -ne 0) { throw 'GUEST_NOT_ISOLATED' }
                    if ((Get-NetIPInterface -AddressFamily IPv4 -InterfaceIndex $adapter[0].ifIndex).Dhcp -ne 'Disabled' -or
                        @(Get-NetIPAddress -InterfaceIndex $adapter[0].ifIndex -AddressFamily IPv4 | Where-Object { $_.IPAddress -eq $existingIp -and $_.PrefixLength -eq 30 }).Count -ne 1) { throw 'LAB_CONTROL_NETWORK_MISMATCH' }
                    $testAddresses=@('192.0.2.11','192.0.2.12','192.0.2.23')
                    foreach ($store in @('ActiveStore','PersistentStore')) {
                        if (@(Get-NetIPAddress -AddressFamily IPv4 -PolicyStore $store | Where-Object IPAddress -in $testAddresses).Count) { throw 'LAB_ADDRESS_COLLISION' }
                    }
                    if ((Test-Path -LiteralPath $directory) -or (Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue) -or
                        (Get-NetFirewallRule -Name $proofRule,$relayRule,$isolationRule -ErrorAction SilentlyContinue)) { throw 'FIXTURE_COLLISION' }
                    if ((Get-Item -LiteralPath 'C:\LAB_ONLY').Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'GUEST_STAGE_REDIRECTED' }
                    $interface=[guid]$adapter[0].InterfaceGuid
                    $previousFixtureRemoved=$null
                    if ($previousRun -ne [guid]::Empty) {
                        $previousId=$previousRun.ToString('D')
                        $previousTaskName="KVP-VipHandoff-$previousId"
                        $previousRuleNames=@("KVP-VipProof-$previousId","KVP-VipRelay-$previousId")
                        $previousDirectory="C:\LAB_ONLY\KVP-VIP-HANDOFF-$previousId"
                        $previousTask=Get-ScheduledTask -TaskPath '\' -TaskName $previousTaskName -ErrorAction SilentlyContinue
                        $previousRules=@(Get-NetFirewallRule -Name $previousRuleNames -ErrorAction SilentlyContinue)
                        if ($previousTask) {
                            $expectedArguments="-NoProfile -NonInteractive -File `"$previousDirectory\run.ps1`" -Node $node -RunId $previousId -Adapter $interface"
                            if ($previousTask.State -eq 'Running' -or $previousTask.Triggers -or @($previousTask.Actions).Count -ne 1 -or
                                $previousTask.Actions[0].Execute -ine "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -or
                                $previousTask.Actions[0].WorkingDirectory -ine $previousDirectory -or
                                $previousTask.Actions[0].Arguments -cnotin @($expectedArguments,"$expectedArguments -ProductManagement",
                                    "$expectedArguments -ConfigurationAuthority", "$expectedArguments -ProductManagement -ConfigurationAuthority",
                                    "$expectedArguments -AuthorityPartition", "$expectedArguments -ProductManagement -AuthorityPartition")) { throw 'PREVIOUS_FIXTURE_TASK_OWNERSHIP_DRIFT' }
                        }
                        if (@($previousRules | Where-Object { $_.Description -cne $previousId }).Count) { throw 'PREVIOUS_FIXTURE_RULE_OWNERSHIP_DRIFT' }
                        if ($previousTask) { Unregister-ScheduledTask -TaskPath '\' -TaskName $previousTaskName -Confirm:$false }
                        if ($previousRules.Count) { $previousRules | Remove-NetFirewallRule }
                        if ((Get-ScheduledTask -TaskPath '\' -TaskName $previousTaskName -ErrorAction SilentlyContinue) -or
                            (Get-NetFirewallRule -Name $previousRuleNames -ErrorAction SilentlyContinue)) { throw 'PREVIOUS_FIXTURE_CLEANUP_FAILED' }
                        $previousFixtureRemoved=$true
                    }
                    if ($management -and (Get-Service -Name 'KermariaVpnServerManagement','KermariaVpnTcpIngress' -ErrorAction SilentlyContinue)) {
                        throw 'PRODUCT_SERVICE_COLLISION'
                    }
                    $ports=@(49473,49475,49476)
                    if ($management) { $ports+=49477 }
                    if (@(Get-NetTCPConnection -State Listen | Where-Object LocalPort -in $ports).Count) {
                        throw 'FIXTURE_PORT_COLLISION'
                    }
                    [pscustomobject]@{computer=$env:COMPUTERNAME;uuid=$uuid;guestIdentityVerified=$true;interface=$interface;index=$adapter[0].ifIndex;alias=$adapter[0].Name;mac=$adapter[0].MacAddress;control=$existingIp;previousFixtureRemoved=$previousFixtureRemoved}
                }
                if ($previousRun -ne [guid]::Empty) {
                    $previousId=$previousRun.ToString('D')
                    $scope=$out.topology[$entry.node]
                    $previousIsolation=Invoke-Command -Session $guest -ArgumentList 'remove',"KVP-VipIsolation-$previousId",$previousId,$entry.ip,$entry.peer,$scope.alias,$scope.interface -ScriptBlock $isolationOperation
                    $scope | Add-Member -NotePropertyName previousIsolationRemoved -NotePropertyValue $previousIsolation.removed
                }
            }
            foreach ($entry in $spec) {
                $node=$entry.node
                $guest=$sessions[$node]
                $out.phase="stage-$node"
                Invoke-Command -Session $guest -ArgumentList $root -ScriptBlock {
                    param($directory)
                    $ErrorActionPreference='Stop'
                    if (Test-Path -LiteralPath $directory) { throw 'STAGE_EXISTS' }
                    [IO.Directory]::CreateDirectory($directory) | Out-Null
                    & icacls.exe $directory /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
                    if ($LASTEXITCODE) { throw 'STAGE_ACL_FAILED' }
                    & icacls.exe $directory /setowner '*S-1-5-32-544' | Out-Null
                    if ($LASTEXITCODE) { throw 'STAGE_OWNER_FAILED' }
                }
                Copy-Item -LiteralPath "$hostRoot\fixture.zip" -Destination "$root\fixture.zip" -ToSession $guest
                $taskPrepared[$node]=$true
                $iface=$out.topology[$node]
                Invoke-Command -Session $guest -ArgumentList $root,$run,$node,$iface.interface,$iface.alias,$entry.ip,$entry.peer,$entry.peerData,$task,$rules[0],$rules[1],$sha,$management,$configuration,$partition -ScriptBlock {
                    param($directory,$id,$node,$interface,$alias,$control,$peer,$peerData,$task,$proofRule,$relayRule,$digest,[bool]$management,[bool]$configuration,[bool]$partition)
                    $ErrorActionPreference='Stop'
                    if ((Get-FileHash -LiteralPath "$directory\fixture.zip").Hash -ine $digest) { throw 'GUEST_ARCHIVE_HASH_MISMATCH' }
                    Expand-Archive -LiteralPath "$directory\fixture.zip" -DestinationPath $directory
                    if (!(Test-Path -LiteralPath "$directory\VipHandoffLab.exe" -PathType Leaf)) { throw 'FIXTURE_EXE_MISSING' }
                    if ($management -and !(Test-Path -LiteralPath "$directory\app\Kermaria.ControlApi.exe" -PathType Leaf)) { throw 'COMMERCIAL_HOST_EXE_MISSING' }
                    $wrapper=@'
param([string]$Node,[guid]$RunId,[guid]$Adapter,[switch]$ProductManagement,[switch]$ConfigurationAuthority,[switch]$AuthorityPartition)
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $MyInvocation.MyCommand.Path
$arguments=@('--lab-only','--node',$Node,'--root',('"' + $root + '"'),'--run',$RunId.ToString('D'),'--interface',$Adapter.ToString('D'))
if ($AuthorityPartition) { $arguments += '--scm-partition' }
elseif ($ConfigurationAuthority) { $arguments += '--scm-configuration' }
elseif ($ProductManagement) { $arguments += '--scm-management' }
try {
    $process=Start-Process -FilePath (Join-Path $root 'VipHandoffLab.exe') -ArgumentList $arguments -WorkingDirectory $root -WindowStyle Hidden -Wait -PassThru -RedirectStandardOutput (Join-Path $root 'stdout.txt') -RedirectStandardError (Join-Path $root 'stderr.txt')
    $code=$process.ExitCode
} catch {
    [IO.File]::WriteAllText((Join-Path $root 'wrapper-error.txt'),$_.Exception.GetType().Name)
    $code=1
}
[IO.File]::WriteAllText((Join-Path $root 'exit.txt.pending'),[string]$code)
[IO.File]::Move((Join-Path $root 'exit.txt.pending'),(Join-Path $root 'exit.txt'))
exit $code
'@
                    [IO.File]::WriteAllText("$directory\run.ps1",$wrapper,[Text.UTF8Encoding]::new($false))
                    foreach ($item in @(Get-Item -LiteralPath $directory) + @(Get-ChildItem -LiteralPath $directory -Force -Recurse)) {
                        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'REDIRECTED_FIXTURE' }
                        & icacls.exe $item.FullName /setowner '*S-1-5-32-544' | Out-Null
                        if ($LASTEXITCODE) { throw 'FIXTURE_OWNER_FAILED' }
                    }
                    New-NetFirewallRule -Name $proofRule -DisplayName $proofRule -Description $id -Direction Inbound -Action Allow -Protocol TCP -LocalPort 49473 -LocalAddress $control -RemoteAddress $peer -InterfaceAlias $alias -Profile Any | Out-Null
                    if (!$configuration) {
                        New-NetFirewallRule -Name $relayRule -DisplayName $relayRule -Description $id -Direction Inbound -Action Allow -Protocol TCP -LocalPort 49475 -LocalAddress '192.0.2.23' -RemoteAddress $peerData -InterfaceAlias $alias -Profile Any | Out-Null
                    }
                    $arguments = "-NoProfile -NonInteractive -File `"$directory\run.ps1`" -Node $node -RunId $id -Adapter $interface"
                    if ($management) { $arguments += ' -ProductManagement' }
                    if ($configuration) { $arguments += ' -ConfigurationAuthority' }
                    if ($partition) { $arguments += ' -AuthorityPartition' }
                    $action=New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument $arguments -WorkingDirectory $directory
                    $principal=New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
                    $settings=New-ScheduledTaskSettingsSet -Hidden -ExecutionTimeLimit (New-TimeSpan -Minutes 10)
                    Register-ScheduledTask -TaskName $task -Action $action -Principal $principal -Settings $settings | Out-Null
                    Start-ScheduledTask -TaskName $task
                }
            }
            $out.phase='exchange-public'
            $publicA=ReadFixtureFile a 'local-public.json'
            $publicB=ReadFixtureFile b 'local-public.json'
            WriteFixtureFile a 'peer-public.json' $publicB
            WriteFixtureFile b 'peer-public.json' $publicA
            $out.readyA=ReadFixtureFile a 'ready.json' 140 | ConvertFrom-Json
            $out.readyB=ReadFixtureFile b 'ready.json' 140 | ConvertFrom-Json
            foreach ($node in 'a','b') {
                $ready=if ($node -eq 'a') { $out.readyA } else { $out.readyB }
                if (!$ready.ok -or $ready.node -cne $node -or [string]$ready.run -ine $run) { throw 'FIXTURE_READY_MISMATCH' }
                $runnerPid=if ($configuration -or $partition) { $ready.fixtureRunnerPid } else { $ready.fixtureRelayPid }
                if ($management -and (!($ready.managementPid -gt 0) -or !($runnerPid -gt 0) -or
                    $ready.managementPid -eq $runnerPid)) { throw 'SCM_MANAGEMENT_PID_MISSING' }
            }
            if ($partition) {
                $out.phase='partition-open'
                Step a 1 'partition-acquire-owner'
                Step b 1 'probe-a'
                Step a 2 'partition-proof-open'
                Step b 2 'partition-proof-open'
                # Both guests must remain running and both collision checks precede creation.
                foreach ($entry in $spec) { if ((VmFor $entry).State -ne 'Running') { throw 'PARTITION_GUEST_NOT_RUNNING' } }
                foreach ($entry in $spec) { IsolationRule $entry 'check' }
                foreach ($entry in $spec) { IsolationRule $entry 'create' }
                foreach ($entry in $spec) { IsolationRule $entry 'verify' }
                $out.phase='partition-blocked'
                ObserveProofListeners 'blocked' $out.readyA.managementPid $out.readyB.managementPid
                Step a 3 'partition-proof-blocked'
                Step b 3 'partition-proof-blocked'
                ObserveProofListeners 'blocked-confirmed' $out.readyA.managementPid $out.readyB.managementPid
                Step b 4 'partition-refuse-follower'
                Step a 4 'partition-owner-live'
                Step b 5 'probe-a'
                Step a 5 'partition-stop-owner'
                Step a 6 'partition-start-owner'
                $restartedPid=$out.steps[-1].result.detail.managementPid
                ObserveProofListeners 'cold' $restartedPid $out.readyB.managementPid
                Step a 7 'partition-refuse-cold'
                ObserveProofListeners 'cold-confirmed' $restartedPid $out.readyB.managementPid
                foreach ($entry in $spec) { IsolationRule $entry 'remove' }
                $out.phase='partition-restored'
                Step a 8 'partition-proof-open'
                Step b 6 'partition-proof-open'
                Step a 9 'partition-acquire-owner'
                Step b 7 'probe-a'
                $out.phase='stop'
                Step a 10 'stop'
                Step b 8 'stop'
            } elseif ($configuration) {
                # Preserve the raw configuration observations, including a legitimate null.
                $out.configurationReadiness=[pscustomobject]@{
                    a=[pscustomobject]@{ Configuration=$(if ($out.readyA.PSObject.Properties['observed']) { $out.readyA.observed }); guestIdentityVerified=$out.topology['a'].guestIdentityVerified }
                    b=[pscustomobject]@{ Configuration=$(if ($out.readyB.PSObject.Properties['observed']) { $out.readyB.observed }); guestIdentityVerified=$out.topology['b'].guestIdentityVerified }
                }
                $out.phase='configuration-handoff'
                Step a 1 'config-acquire'
                Step a 2 'config-write-1'
                Step b 1 'config-await-1'
                Step a 3 'config-confirm-1'
                Step a 4 'config-release'
                Step b 2 'config-acquire'
                Step a 5 'config-offline'
                Step b 3 'config-write-2'
                Step a 6 'config-online'
                Step a 7 'config-await-2'
                Step b 4 'config-confirm-2'
                Step a 8 'config-stale-write'
                Step b 5 'config-stale-leader'
                $release=$out.steps[4].result.detail
                $acquire=$out.steps[5].result.detail
                if ([guid]$release.transfer -eq [guid]::Empty -or $release.transfer -cne $acquire.transfer) { throw 'CONFIG_TRANSFER_ID_MISMATCH' }
                $first=$out.steps[3].result.detail.sha256
                $second=$out.steps[10].result.detail.sha256
                if ($first -cne $out.steps[2].result.detail.historySha256 -or $second -cne $out.steps[9].result.detail.historySha256 -or
                    $second -cne $out.steps[11].result.detail.historySha256 -or $second -cne $out.steps[12].result.detail.historySha256 -or
                    $first -eq $second) { throw 'CONFIG_HISTORY_DIGEST_MISMATCH' }
                $out.phase='stop'
                Step a 9 'stop'
                Step b 6 'stop'
                if ($out.steps[13].result.observed.historySha256 -cne $second -or $out.steps[14].result.observed.historySha256 -cne $second) {
                    throw 'CONFIG_STOP_HISTORY_DIGEST_MISMATCH'
                }
            } else {
                $out.phase='handoff'
                Step a 1 'acquire'
                Step b 1 'expect-refused'
                Step b 2 'probe-a'
                $out.neighborBefore=ObserveNeighbor b $out.topology['a'].mac
                Step a 2 'release'
                Step b 3 'acquire'
                Step a 3 'probe-b'
                $out.neighborAfter=ObserveNeighbor a $out.topology['b'].mac
                if ($out.steps[0].result.observed.phase -ne 'Held' -or $out.steps[0].result.observed.epoch -ne 1 -or
                    !$out.steps[0].result.observed.localPermit -or !$out.steps[0].result.observed.relayAdmission -or
                    $out.steps[0].result.observed.presence -ne 'Present' -or $out.steps[1].result.observed.localPermit -or
                    $out.steps[1].result.observed.presence -ne 'Absent' -or
                    $out.steps[3].result.observed.phase -ne 'Released' -or $out.steps[3].result.observed.epoch -ne 2 -or
                    $out.steps[3].result.observed.presence -ne 'Absent' -or $out.steps[3].result.observed.relayAdmission -or
                    $out.steps[4].result.observed.phase -ne 'Held' -or $out.steps[4].result.observed.epoch -ne 2 -or
                    !$out.steps[4].result.observed.localPermit -or !$out.steps[4].result.observed.relayAdmission -or
                    $out.steps[4].result.observed.presence -ne 'Present') { throw 'HANDOFF_STATE_MISMATCH' }
                $out.phase='stop'
                Step a 4 'stop'
                Step b 4 'stop'
            }
            foreach ($entry in $spec) {
                if ((ReadFixtureFile $entry.node 'exit.txt') -ne '0') { throw 'FIXTURE_EXIT_FAILURE' }
                Invoke-Command -Session $sessions[$entry.node] -ArgumentList $task -ScriptBlock {
                    param($name)
                    $limit=[DateTimeOffset]::UtcNow.AddSeconds(10)
                    while ((Get-ScheduledTask -TaskName $name -ErrorAction Stop).State -eq 'Running') {
                        if ([DateTimeOffset]::UtcNow -ge $limit) { throw 'FIXTURE_TASK_EXIT_UNCONFIRMED' }
                        Start-Sleep -Milliseconds 250
                    }
                }
            }
            $out.success=$true
        }
        catch { if (!$out.error) { $out.error=$_.Exception.Message } }
        finally {
            $isolationCleanupByNode=@{}; $isolationErrors=@{}
            if ($partition) {
                foreach ($entry in $spec) {
                    $node=$entry.node
                    try {
                        $marker="$hostRoot\isolation-$node"
                        if (Test-Path -LiteralPath $marker -PathType Leaf) {
                            if ([IO.File]::ReadAllText($marker) -cne $run) { throw 'ISOLATION_MARKER_MISMATCH' }
                            if ($sessions[$node]) {
                                $isolationCleanup=Invoke-Command -Session $sessions[$node] -ArgumentList 'remove',$rules[2],$run,$entry.ip,$entry.peer,'',[guid]::Empty -ScriptBlock $isolationOperation
                                if ($isolationCleanup.removed) { [IO.File]::WriteAllText("$hostRoot\isolation-removed-$node",$run) }
                            } elseif ((Test-Path -LiteralPath "$hostRoot\isolation-removed-$node" -PathType Leaf) -and
                                [IO.File]::ReadAllText("$hostRoot\isolation-removed-$node") -ceq $run) {
                                $isolationCleanup=[pscustomobject]@{operation='previously-verified';removed=$true}
                            } else { throw 'ISOLATION_OBSERVATION_UNAVAILABLE' }
                        } else {
                            $isolationCleanup=[pscustomobject]@{operation='not-created';removed=$true;creationAttempted=$false}
                        }
                        if (!$out.isolation.ContainsKey($node)) { $out.isolation[$node]=@() }
                        $out.isolation[$node]+= $isolationCleanup
                        $isolationCleanupByNode[$node]=$isolationCleanup.removed
                    } catch { $isolationErrors[$node]=$_.Exception.Message; $isolationCleanupByNode[$node]=$false }
                }
            }
            foreach ($entry in $spec) {
                $node=$entry.node
                $final=[ordered]@{state='Unknown';taskRemoved=$false;rulesRemoved=$false;addressesAbsent=$false;productServicesAbsent=$null;productCredentialsAbsent=$null;runnerError=$null;stopError=$null;error=$null;isolationRemoved=$(if ($partition) { $isolationCleanupByNode[$node] } else { $null })}
                try {
                    $guest=$sessions[$node]
                    if ($guest -and $taskPrepared[$node]) {
                        if (!$out.success -and !$stopRequested[$node]) {
                            try {
                                $null=ReadFixtureFile $node 'ready.json' 3
                                Step $node (1+[int]$lastCommand[$node]) 'stop'
                                $null=ReadFixtureFile $node 'exit.txt' 10
                            } catch { $final.stopError=$_.Exception.Message }
                        }
                        $cleanup=Invoke-Command -Session $guest -ArgumentList $root,$run,$task,$rules[0],$rules[1],$management -ScriptBlock {
                            param($directory,$id,$task,$proofRule,$relayRule,[bool]$management)
                            $ErrorActionPreference='Stop'
                            $ruleNames=@($proofRule,$relayRule)
                            $taskInfo=Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue
                            $limit=[DateTimeOffset]::UtcNow.AddSeconds(5)
                            while ($taskInfo -and $taskInfo.State -eq 'Running' -and [DateTimeOffset]::UtcNow -lt $limit) {
                                Start-Sleep -Milliseconds 250
                                $taskInfo=Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue
                            }
                            if ($taskInfo -and $taskInfo.State -eq 'Running') { throw 'FIXTURE_TASK_STILL_RUNNING' }
                            if ($taskInfo) {
                                if (@($taskInfo.Actions).Count -ne 1 -or
                                    $taskInfo.Actions[0].Execute -ine "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -or
                                    !$taskInfo.Actions[0].Arguments.StartsWith("-NoProfile -NonInteractive -File `"$directory\run.ps1`" ", [StringComparison]::Ordinal)) { throw 'FIXTURE_TASK_OWNERSHIP_DRIFT' }
                                Unregister-ScheduledTask -TaskName $task -Confirm:$false
                            }
                            foreach ($name in $ruleNames) {
                                $rule=Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue
                                if ($rule) {
                                    if ($rule.Description -cne $id) { throw 'FIXTURE_RULE_OWNERSHIP_DRIFT' }
                                    $rule | Remove-NetFirewallRule
                                }
                            }
                            $addresses=@(foreach ($store in @('ActiveStore','PersistentStore')) {
                                Get-NetIPAddress -AddressFamily IPv4 -PolicyStore $store | Where-Object IPAddress -in @('192.0.2.11','192.0.2.12','192.0.2.23')
                            })
                            $errorPath=Join-Path $directory 'stderr.txt'
                            $runnerError=if ((Test-Path -LiteralPath $errorPath -PathType Leaf) -and (Get-Item -LiteralPath $errorPath).Length -le 16384) { [IO.File]::ReadAllText($errorPath) } else { $null }
                            $servicesAbsent=if ($management) { !(Get-Service -Name 'KermariaVpnServerManagement','KermariaVpnTcpIngress' -ErrorAction SilentlyContinue) }
                            $credentialsAbsent=if ($management) {
                                $short=$id.Replace('-','')
                                $subjects=@("CN=Lab CA $short-a","CN=Lab CA $short-b")
                                $roots=@(Get-ChildItem -LiteralPath Cert:\LocalMachine\Root | Where-Object Subject -in $subjects)
                                $leaves=@(Get-ChildItem -LiteralPath Cert:\LocalMachine\My | Where-Object Issuer -in $subjects)
                                $keys=@(foreach ($side in 'a','b') {
                                    foreach ($role in 'server','client') {
                                        $keyName="KVP-VIP-HANDOFF-$short-$side-$role"
                                        if ([Security.Cryptography.CngKey]::Exists($keyName,[Security.Cryptography.CngProvider]::MicrosoftSoftwareKeyStorageProvider,
                                            [Security.Cryptography.CngKeyOpenOptions]::MachineKey)) { $keyName }
                                    }
                                })
                                !$roots.Count -and !$leaves.Count -and !$keys.Count -and !(Test-Path -LiteralPath "$directory\product-data\administrator.token")
                            }
                            [pscustomobject]@{taskRemoved=!(Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue);rulesRemoved=!(Get-NetFirewallRule -Name $ruleNames -ErrorAction SilentlyContinue);addressesAbsent=$addresses.Count -eq 0;productServicesAbsent=$servicesAbsent;productCredentialsAbsent=$credentialsAbsent;runnerError=$runnerError}
                        }
                        $final.taskRemoved=$cleanup.taskRemoved; $final.rulesRemoved=$cleanup.rulesRemoved; $final.addressesAbsent=$cleanup.addressesAbsent
                        $final.productServicesAbsent=$cleanup.productServicesAbsent; $final.productCredentialsAbsent=$cleanup.productCredentialsAbsent; $final.runnerError=$cleanup.runnerError
                    }
                } catch { $final.error=$_.Exception.Message }
                finally { if ($sessions[$node]) { Remove-PSSession $sessions[$node] -ErrorAction SilentlyContinue } }
                try {
                    if ($booted[$node]) {
                        $vm=VmFor $entry
                        if ($vm.State -eq 'Running') {
                            $stopJob=Stop-VM -VM $vm -AsJob -Confirm:$false
                            if (!(Wait-Job $stopJob -Timeout 120)) { Stop-Job $stopJob; throw 'GRACEFUL_STOP_TIMEOUT' }
                            Receive-Job $stopJob -ErrorAction Stop | Out-Null
                            Remove-Job $stopJob
                        }
                    }
                    $final.state=(VmFor $entry).State.ToString()
                    if ($booted[$node] -and $final.state -eq 'Off' -and $final.taskRemoved -and $final.rulesRemoved -and $final.addressesAbsent -and
                        (!$management -or ($final.productServicesAbsent -and $final.productCredentialsAbsent)) -and (!$partition -or $final.isolationRemoved)) {
                        [IO.File]::WriteAllText("$hostRoot\restored-$node",(Get-Date).ToUniversalTime().ToString('o'))
                    }
                } catch { $final.error=$_.Exception.Message }
                if ($isolationErrors.ContainsKey($node)) { $final.error=$isolationErrors[$node] }
                $out.postflight[$node]=$final
                if ($final.state -ne 'Off' -or !$final.taskRemoved -or !$final.rulesRemoved -or !$final.addressesAbsent -or
                    ($management -and (!$final.productServicesAbsent -or !$final.productCredentialsAbsent)) -or ($partition -and !$final.isolationRemoved) -or $final.error) { $out.success=$false }
            }
        }
        [pscustomobject]$out
    }
    $job = Invoke-Command -Session $session -AsJob -ArgumentList $client,$gateway,$id,$hostRoot,$FixtureSha256,$PreviousFailedRunId,$false,$ProductManagement.IsPresent,$ConfigurationAuthority.IsPresent,$AuthorityPartition.IsPresent -ScriptBlock $runFixture
    if (!(Wait-Job $job -Timeout 1200)) {
        $result.status='TIMEOUT'
        Stop-Job $job
        $recovery=New-PSSession -ComputerName 'KERMARIA-SRV-01.home.bzh' -ErrorAction Stop
        try {
            $result.observation=Invoke-Command -Session $recovery -ArgumentList $client,$gateway,$id,$hostRoot,$FixtureSha256,$PreviousFailedRunId,$true,$ProductManagement.IsPresent,$ConfigurationAuthority.IsPresent,$AuthorityPartition.IsPresent -ScriptBlock $runFixture
        } finally { Remove-PSSession $recovery }
        throw 'LAB_JOB_TIMEOUT'
    }
    $result.observation=Receive-Job $job -ErrorAction Stop
    if ($AuthorityPartition -and !$result.observation.success -and @($result.observation.postflight.Values | Where-Object { $_.isolationRemoved -eq $false }).Count) {
        $recovery=New-PSSession -ComputerName 'KERMARIA-SRV-01.home.bzh' -ErrorAction Stop
        try {
            $result.recovery=Invoke-Command -Session $recovery -ArgumentList $client,$gateway,$id,$hostRoot,$FixtureSha256,$PreviousFailedRunId,$true,$ProductManagement.IsPresent,$ConfigurationAuthority.IsPresent,$true -ScriptBlock $runFixture
        } finally { Remove-PSSession $recovery }
    }
    if (!$result.observation.success) { throw 'FIXTURE_OR_RESTORE_FAILED' }
    $result.status='PASS'
}
catch { $result.error=$_.Exception.Message }
finally {
    if ($job) { Remove-Job -Job $job -Force -ErrorAction SilentlyContinue }
    if ($session) { Remove-PSSession -Session $session -ErrorAction SilentlyContinue }
    $client=$null; $gateway=$null
    $result.finishedUtc=[DateTimeOffset]::UtcNow.ToString('o')
    $stream=[IO.File]::Open($reportFile,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try { $bytes=[Text.UTF8Encoding]::new($false).GetBytes(($result | ConvertTo-Json -Depth 20)); $stream.Write($bytes,0,$bytes.Length) }
    finally { $stream.Dispose() }
}
if ($result.status -ne 'PASS') { throw 'VIP_HANDOFF_LAB_FAILED: consult the report' }
