# LAB_ONLY : transfert d'un probe Rust et observation du seul invitÃ© serveur DEV.
# Aucun module WPF, installation, pare-feu, route, service ni changement Hyper-V.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('LAB_ONLY')][string]$Scope,
    [Parameter(Mandatory)][pscredential]$ServerCredential,
    [Parameter(Mandatory)][string]$ProbePath,
    [Parameter(Mandatory)][ValidatePattern('^[a-z0-9-]{1,32}$')][string]$RunId,
    [ValidateSet('observe','deadline','wrong-password','owner-wait','backend-exit')][string]$Scenario='observe'
)
$ErrorActionPreference='Stop'
$probe=[IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $ProbePath))
$payload=[Convert]::ToBase64String($probe)
$hash=(Get-FileHash -LiteralPath $ProbePath -Algorithm SHA256).Hash
Invoke-Command -ComputerName KERMARIA-SRV-01.home.bzh -ArgumentList $ServerCredential,$payload,$hash,$RunId,$Scenario -ScriptBlock {
    param($credential,$payload,$hash,$runId,$scenario)
    $ErrorActionPreference='Stop'
    $vm=Get-VM -Name KVP-P10-SERVER
    if([string]$vm.Id -ne 'c31f4734-7a60-4851-8925-a4c70175a0e1' -or $vm.State -ne 'Running'){throw 'DEV identity/state mismatch'}
    $nics=@(Get-VMNetworkAdapter -VM $vm)
    if($nics.Count -ne 2){throw 'Unexpected DEV topology'}
    foreach($nic in $nics){if((Get-VMSwitch -Id $nic.SwitchId).SwitchType -ne 'Private'){throw 'Private network required'}}
    if((Get-VMFirmware -VM $vm).SecureBoot -ne 'On'){throw 'Secure Boot required'}
    if(-not (Get-VMSnapshot -VM $vm -Name KVP-OPENVPN-PRETUNNEL-20261106)){throw 'Checkpoint missing'}
    Invoke-Command -VMId $vm.Id -Credential $credential -ArgumentList $payload,$hash,$runId,$scenario -ScriptBlock {
        param($payload,$hash,$runId,$scenario)
        $ErrorActionPreference='Stop'
        if($env:COMPUTERNAME -ne 'WIN-A23GHFAEL9P' -or -not (Confirm-SecureBootUEFI)){throw 'Wrong guest/security'}
        function Baseline {
            [ordered]@{
                Adapters=@(Get-NetAdapter | Sort-Object InterfaceGuid | Select-Object InterfaceGuid,Status,ifIndex)
                Addresses=@(Get-NetIPAddress | Sort-Object InterfaceIndex,IPAddress | Select-Object InterfaceIndex,IPAddress,PrefixLength,PrefixOrigin)
                Routes=@(Get-NetRoute | Sort-Object InterfaceIndex,DestinationPrefix,NextHop | Select-Object InterfaceIndex,DestinationPrefix,NextHop,RouteMetric)
                Firewall=@(Get-NetFirewallProfile | Sort-Object Name | Select-Object Name,Enabled)
                Services=@(Get-Service OpenVPNService,OpenVPNServiceInteractive | Sort-Object Name | Select-Object Name,Status,StartType)
            } | ConvertTo-Json -Depth 6 -Compress
        }
        if(@(Get-Process openvpn -ErrorAction SilentlyContinue).Count){throw 'Backend already running'}
        if(@(Get-NetRoute | Where-Object DestinationPrefix -in @('0.0.0.0/0','::/0')).Count){throw 'Default route exists'}
        $before=Baseline
        $secretBefore=@(Get-ChildItem $env:TEMP -Directory -Filter 'kvp-community-held-*' | Select-Object -ExpandProperty Name)
        $root=Join-Path $env:LOCALAPPDATA "KvpRustCommunityHeld20261106-$runId"
        if(Test-Path -LiteralPath $root){throw 'Run already exists'}
        [void](New-Item -ItemType Directory -Path $root)
        $exe=Join-Path $root 'kvp-openvpn-windows-community-held.exe'
        [IO.File]::WriteAllBytes($exe,[Convert]::FromBase64String($payload))
        if((Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash -ne $hash){throw 'Transfer mismatch'}
        $start=[Diagnostics.ProcessStartInfo]::new()
        $start.FileName=$exe; $start.Arguments="LAB_ONLY $scenario"
        $start.UseShellExecute=$false; $start.CreateNoWindow=$true
        $start.RedirectStandardOutput=$true; $start.RedirectStandardError=$true
        $process=[Diagnostics.Process]::new(); $process.StartInfo=$start
        [void]$process.Start()
        $errTask=$process.StandardError.ReadToEndAsync()
        $ownerKilled=$false; $ownedBackend=$null; $first=''
        if($scenario -in @('owner-wait','backend-exit')){
            $lineTask=$process.StandardOutput.ReadLineAsync()
            if(-not $lineTask.Wait(20000)){ $process.Kill(); throw 'Held barrier timeout' }
            $first=$lineTask.GetAwaiter().GetResult()
            if($first -notmatch '^LAB_ONLY child_pid=([0-9]+) atomic_job=true hold_released=false$'){
                $process.WaitForExit(5000) | Out-Null
                throw 'Held barrier missing'
            }
            $ownedBackend=[uint32]$Matches[1]
            $candidate=Get-CimInstance Win32_Process -Filter "ProcessId=$ownedBackend"
            if($candidate.Name -ne 'openvpn.exe' -or $candidate.ParentProcessId -ne $process.Id){throw 'Owned child identity mismatch'}
            if($scenario -eq 'owner-wait'){ $process.Kill(); $ownerKilled=$true }
            else { Stop-Process -Id $ownedBackend -Force -ErrorAction Stop }
        }
        $outTask=$process.StandardOutput.ReadToEndAsync()
        if(-not $process.WaitForExit(25000)){ $process.Kill(); $process.WaitForExit(5000) | Out-Null; throw 'Probe deadline exceeded' }
        $stdout=$first + "`n" + $outTask.GetAwaiter().GetResult(); $stderr=$errTask.GetAwaiter().GetResult()
        $exit=$process.ExitCode
        $process.Dispose()
        # Les seules sorties exposÃ©es sont les marqueurs Rust constants.
        $safe=@(($stdout + "`n" + $stderr) -split "`r?`n" | Where-Object {$_ -match '^LAB_ONLY [a-z_]+=[a-zA-Z0-9_= .]+$'})
        $after=Baseline
        $secretAfter=@(Get-ChildItem $env:TEMP -Directory -Filter 'kvp-community-held-*' | Select-Object -ExpandProperty Name)
        $newSecrets=@($secretAfter | Where-Object {$_ -notin $secretBefore}).Count
        $backendRemaining=@(Get-Process openvpn -ErrorAction SilentlyContinue).Count
        $heldMarker=@($safe | Where-Object {$_ -match '^LAB_ONLY child_pid=[0-9]+ atomic_job=true hold_released=false$'}).Count -eq 1
        $expected=switch($scenario){
            'observe' { $exit -eq 0 -and $heldMarker }
            'deadline' { $exit -eq 0 -and $heldMarker }
            'wrong-password' { $exit -eq 0 -and @($safe | Where-Object {$_ -like '*wrong_password=rejected*held=unobserved*'}).Count -eq 1 }
            'backend-exit' { $exit -eq 1 -and $heldMarker -and $safe -contains 'LAB_ONLY community_held=failed error=BrokenPipe' }
            'owner-wait' { $ownerKilled -and $heldMarker -and $exit -ne 0 }
        }
        $restored=$before -ceq $after
        $result=[ordered]@{Scenario=$scenario; ObservedUtc=[DateTime]::UtcNow.ToString('o'); VmId='c31f4734-7a60-4851-8925-a4c70175a0e1'; Guest=$env:COMPUTERNAME; ProbeSha256=$hash; ExitCode=$exit; OwnerKilled=$ownerKilled; OwnedBackendPid=$ownedBackend; Markers=$safe; BaselineRestored=$restored; OpenVpnRemaining=$backendRemaining; NewSecretDirectories=$newSecrets; SecureBoot=Confirm-SecureBootUEFI; ProductConnected=$false; Passed=($expected -and $restored -and $backendRemaining -eq 0 -and $newSecrets -eq 0)}
        [pscustomobject]$result
    }
} | Select-Object * -ExcludeProperty PSComputerName,RunspaceId,PSShowComputerName
