# Fixed embedded operation. No arbitrary command, scriptblock, remote target or secret argument.
param([Parameter(Mandatory=$true)][ValidateLength(1,16384)][string]$RequestBase64)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$stage = 'preflight'
try {
    $r = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($RequestBase64)) | ConvertFrom-Json
    if ($r.ExpectedMachineName -cne $env:COMPUTERNAME -or [Guid]$r.ExpectedSmbiosId -eq [Guid]::Empty -or
        [Guid](Get-CimInstance -ClassName Win32_ComputerSystemProduct).UUID -ne [Guid]$r.ExpectedSmbiosId) { throw 'TargetMismatch' }
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'AdministratorRequired' }
    if ($r.Operation -notin @('InitializeVpnRole','ConfigureIpsecPolicy','ReplaceStaticPool') -or $r.IpsecPolicy -cne 'Aes256Sha256Group14NoPfs') { throw 'UnsupportedOperation' }
    if ([string]::IsNullOrWhiteSpace($r.AuditOperationId) -or [string]::IsNullOrWhiteSpace($r.RollbackPlanReference)) { throw 'AuthorizationContextMissing' }
    if ($r.Ikev2Ports -lt 0 -or $r.Ikev2Ports -gt 1024 -or $r.L2tpPorts -lt 0 -or $r.L2tpPorts -gt 1024 -or
        (@($r.Protocols) -contains 'Ikev2') -ne ($r.Ikev2Ports -gt 0) -or
        (@($r.Protocols) -contains 'L2tpIpsec') -ne ($r.L2tpPorts -gt 0) -or @($r.Protocols).Count -ne @($r.Protocols | Select-Object -Unique).Count -or
        @($r.Protocols | Where-Object { $_ -notin @('Ikev2','L2tpIpsec') }).Count -ne 0) { throw 'InvalidProtocols' }
    function Convert-PrivateV4([string]$value) {
        $ip = [Net.IPAddress]::Parse($value)
        if ($ip.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or $ip.ToString() -cne $value) { throw 'IPv4Required' }
        $b = $ip.GetAddressBytes()
        if (-not ($b[0] -eq 10 -or ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or ($b[0] -eq 192 -and $b[1] -eq 168))) { throw 'PrivateRangeRequired' }
        return [UInt64]$b[0]*16777216 + [UInt64]$b[1]*65536 + [UInt64]$b[2]*256 + [UInt64]$b[3]
    }
    $first = Convert-PrivateV4 $r.First; $last = Convert-PrivateV4 $r.Last
    if ($first -gt $last -or ([Net.IPAddress]::Parse($r.First).GetAddressBytes()[0] -ne [Net.IPAddress]::Parse($r.Last).GetAddressBytes()[0])) { throw 'InvalidRange' }
    $moduleRoot = Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::System)) 'WindowsPowerShell\v1.0\Modules'
    Import-Module (Join-Path $moduleRoot 'ServerManager\ServerManager.psd1') -ErrorAction Stop
    foreach ($feature in @('RemoteAccess','DirectAccess-VPN')) {
        $f = Get-WindowsFeature -Name $feature
        if (-not $f.Installed) { throw 'OfflineRolePrerequisiteMissing' }
    }
    Import-Module (Join-Path $moduleRoot 'RemoteAccess\RemoteAccess.psd1') -ErrorAction Stop
    $access = Get-RemoteAccess -ErrorAction Stop
    if ([string]$access.VpnStatus -ceq 'Installed') {
        $connections = @(Get-RemoteAccessConnectionStatistics -ErrorAction Stop)
        if ($connections.Count -ne 0) { throw 'ActiveConnectionsRequireMaintenance' }
    }
    if ($r.Operation -ceq 'InitializeVpnRole') {
        if (@($r.Protocols).Count -ne 2) { throw 'InitialRoleRequiresExplicitBothProtocols' }
        if ([string]$access.VpnStatus -cne 'Uninstalled') { throw 'ExistingVpnRoleWillNotBeReplaced' }
        $stage = 'initialize-vpn-role'
        Install-RemoteAccess -VpnType Vpn -IPAddressRange @([string]$r.First,[string]$r.Last) -ErrorAction Stop | Out-Null
    } elseif ([string]$access.VpnStatus -cne 'Installed') { throw 'VpnRoleNotInstalled' }
    if ($r.Operation -ceq 'ReplaceStaticPool') {
        if ($null -eq $r.AuthorizedPreviousPool -or @($r.AuthorizedPreviousPool).Count -gt 16) { throw 'PreviousPoolAuthorizationMissing' }
        function Read-StaticPool {
            $assignment = @(Get-CimInstance -Namespace 'root\Microsoft\Windows\RemoteAccess' -ClassName VpnIPAddressAssignment -ErrorAction Stop)
            if ($assignment.Count -ne 1 -or [string]$assignment[0].IPAssignmentMethod -cne 'StaticPool') { throw 'StaticPoolRequired' }
            $result = @{}
            foreach ($range in @($assignment[0].IPAddressRange)) {
                if ($null -eq $range) { continue }
                $start = [string]$range.StartIPAddress; $end = [string]$range.EndIPAddress
                $a = Convert-PrivateV4 $start; $b = Convert-PrivateV4 $end
                if ($a -gt $b -or $result.ContainsKey($start)) { throw 'InvalidPoolReadback' }
                $result[$start] = $end
            }
            return ,$result
        }
        function Assert-PoolAndNoSessions([hashtable]$expected) {
            if (@(Get-RemoteAccessConnectionStatistics -ErrorAction Stop).Count -ne 0) { throw 'ActiveConnectionsRequireMaintenance' }
            $current = Read-StaticPool
            if ($current.Count -ne $expected.Count) { throw 'PreviousPoolChanged' }
            foreach ($key in $expected.Keys) {
                if (-not $current.ContainsKey($key) -or $current[$key] -cne $expected[$key]) { throw 'PreviousPoolChanged' }
            }
        }
        $working = @{}
        foreach ($old in @($r.AuthorizedPreviousPool)) {
            $a = Convert-PrivateV4 $old.First; $b = Convert-PrivateV4 $old.Last
            if ($a -gt $b -or $working.ContainsKey([string]$old.First)) { throw 'InvalidPreviousPool' }
            $working[[string]$old.First] = [string]$old.Last
        }
        Assert-PoolAndNoSessions $working
        $desiredStart = [string]$r.First; $desiredEnd = [string]$r.Last
        $alreadyThere = $working.ContainsKey($desiredStart) -and $working[$desiredStart] -ceq $desiredEnd
        if (-not $alreadyThere) {
            $overlaps = @($working.Keys | Where-Object {
                (Convert-PrivateV4 $_) -le $last -and (Convert-PrivateV4 $working[$_]) -ge $first
            })
            # If overlap prevents add-first, remove only exact authorized overlapping ranges.
            # Removing the last range requires an explicit request; no temporary pool or DHCP transition.
            if ($overlaps.Count -eq $working.Count -and $overlaps.Count -gt 0 -and -not $r.AllowLastRangeRemoval) { throw 'LastRangeRemovalNotAuthorized' }
            foreach ($key in $overlaps) {
                Assert-PoolAndNoSessions $working
                $forceLast = $working.Count -eq 1
                $stage = 'remove-authorized-overlap'
                Remove-VpnIPAddressRange -IPAddress $key -Force:$forceLast -Confirm:$false -ErrorAction Stop | Out-Null
                $working.Remove($key)
                Assert-PoolAndNoSessions $working
            }
            Assert-PoolAndNoSessions $working
            $stage = 'add-desired-static-range'
            Add-VpnIPAddressRange -IPAddressRange @($desiredStart,$desiredEnd) -Confirm:$false -ErrorAction Stop | Out-Null
            $working[$desiredStart] = $desiredEnd
            Assert-PoolAndNoSessions $working
        }
        # Non-overlapping transitions add desired BEFORE deleting old ranges.
        foreach ($key in @($working.Keys | Where-Object { $_ -cne $desiredStart })) {
            Assert-PoolAndNoSessions $working
            $stage = 'remove-authorized-old-range'
            Remove-VpnIPAddressRange -IPAddress $key -Confirm:$false -ErrorAction Stop | Out-Null
            $working.Remove($key)
            Assert-PoolAndNoSessions $working
        }
        $expectedFinal = @{}; $expectedFinal[$desiredStart] = $desiredEnd
        Assert-PoolAndNoSessions $expectedFinal
        [ordered]@{ Stage='static-pool-readback-verified'; OperationId=$r.AuditOperationId; IPAssignmentMethod='StaticPool';
            First=$desiredStart; Last=$desiredEnd; RestartPerformed=$false; TransportValidated=$false } | ConvertTo-Json -Compress
        exit 0
    }
    foreach ($protocol in @($r.Protocols)) {
        $tunnel = if ($protocol -ceq 'Ikev2') { 'IKEv2' } else { 'L2TP' }
        $stage = 'configure-' + $tunnel
        Set-VpnServerConfiguration -TunnelType $tunnel -CustomPolicy -EncryptionMethod AES256 -IntegrityCheckMethod SHA256 `
            -DHGroup Group14 -CipherTransformConstants AES256 -AuthenticationTransformConstants SHA256128 -PfsGroup None `
            -Ikev2Ports ([UInt32]$r.Ikev2Ports) -L2tpPorts ([UInt32]$r.L2tpPorts) -Confirm:$false -ErrorAction Stop | Out-Null
        # Read back submitted policy values; a schema mismatch is an error, never an assumed application.
        $actual = Get-VpnServerConfiguration -TunnelType $tunnel -ErrorAction Stop
        foreach ($pair in @(@('EncryptionMethod','AES256'),@('IntegrityCheckMethod','SHA256'),@('DHGroup','Group14'),
            @('CipherTransformConstants','AES256'),@('AuthenticationTransformConstants','SHA256128'),@('PfsGroup','None'))) {
            if ([string]$actual.($pair[0]) -cne $pair[1]) { throw 'PolicyReadbackMismatch' }
        }
    }
    [ordered]@{ Stage='commands-completed'; OperationId=$r.AuditOperationId; TransportValidated=$false; AdmissionEnabled=$false;
        RestartPerformed=$false; OtherListenersControlled=$false; AuthenticationConfigured=$false } | ConvertTo-Json -Compress
    exit 0
} catch {
    # No exception serialization: provider messages may contain user/environment data.
    $known = @('TargetMismatch','AdministratorRequired','UnsupportedOperation','AuthorizationContextMissing','InvalidProtocols',
        'IPv4Required','PrivateRangeRequired','InvalidRange','OfflineRolePrerequisiteMissing','ActiveConnectionsRequireMaintenance',
        'InitialRoleRequiresExplicitBothProtocols','ExistingVpnRoleWillNotBeReplaced','VpnRoleNotInstalled','PolicyReadbackMismatch',
        'PreviousPoolAuthorizationMissing','StaticPoolRequired','InvalidPoolReadback','PreviousPoolChanged','InvalidPreviousPool','LastRangeRemovalNotAuthorized')
    $reason = if ($_.Exception.Message -cin $known) { $_.Exception.Message } else { 'ProviderCommandFailed' }
    [ordered]@{ Stage=$stage; ErrorType=$_.Exception.GetType().Name; MayHavePartialEffects=($stage -ne 'preflight');
        Reason=$reason; TransportValidated=$false; RollbackAutomatic=$false } | ConvertTo-Json -Compress | Write-Output
    exit 1
}
