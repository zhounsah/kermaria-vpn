# LAB_ONLY politique Kermaria v2 : deux VM DEV privÃƒÂ©es fixes. Aucun module WPF ni configuration globale.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('LAB_ONLY')][string]$Scope,
    [Parameter(Mandatory)][pscredential]$WpfCredential,
    [Parameter(Mandatory)][pscredential]$ServerCredential,
    [Parameter(Mandatory)][string]$BinaryDirectory,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{40}$')][string]$SourceRevision,
    [Parameter(Mandatory)][ValidatePattern('^[a-z0-9-]{1,24}$')][string]$RunId,
    [ValidateSet('Positive','BadSignature','Replay','LeaseExpiry','Revoke','InvalidRefresh')][string]$Scenario='Positive',
    [ValidateRange(65536,1048576)][int]$WpfUdpReceiveBufferBytes
)
$ErrorActionPreference='Stop'
$payload=@{}
foreach($name in 'kvp-openvpn-windows-tunnel-lab.exe','kvp-openvpn-tunnel-grant-lab.exe'){
    $path=Join-Path $BinaryDirectory $name
    $payload[$name]=@{Bytes=[Convert]::ToBase64String([IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $path)));Hash=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash}
}
Invoke-Command -ComputerName KERMARIA-SRV-01.home.bzh -ArgumentList $WpfCredential,$ServerCredential,$payload,$RunId,$Scenario,$SourceRevision,$WpfUdpReceiveBufferBytes -ScriptBlock {
    param($wc,$sc,$payload,$runId,$scenario,$sourceRevision,$wpfUdpReceiveBufferBytes)
    $ErrorActionPreference='Stop'
    $sessions=@{};$prepared=@{};$result=[ordered]@{RunId=$runId;Scenario=$scenario;SourceRevision=$sourceRevision;ObservedUtc=[datetime]::UtcNow.ToString('o');ProductConnected=$false;ExternalBackups='NotVerified';CheckpointRestoreTested=$false;Rollback='Owned processes stopped; exact firewall filters checked; TAP baseline compared; no automatic checkpoint restore';Preflight=@();Native=@();Teardown=@();Failure=$null}
    try {
        foreach($side in 'server','wpf'){
            $vm=Get-VM -Name $(if($side -eq 'server'){'KVP-P10-SERVER'}else{'KVP-P10-WPF-NATIVE-20261105'})
            $id=if($side -eq 'server'){'c31f4734-7a60-4851-8925-a4c70175a0e1'}else{'f3449f28-bf6d-44e1-9041-d376dcfae087'}
            if([string]$vm.Id -ne $id -or $vm.State -ne 'Running' -or (Get-VMFirmware -VM $vm).SecureBoot -ne 'On'){throw 'VM identity/security mismatch'}
            $nics=@(Get-VMNetworkAdapter -VM $vm)
            if($nics.Count -ne $(if($side -eq 'server'){2}else{1})){throw 'VM topology mismatch'}
            foreach($nic in $nics){if((Get-VMSwitch -Id $nic.SwitchId).SwitchType -ne 'Private'){throw 'Private switch required'}}
            if('f0e42b40-096d-4807-aa63-e3dc077f5a96' -notin @($nics | ForEach-Object {[string]$_.SwitchId})){throw 'Private wire mismatch'}
            $checkpoint=Get-VMSnapshot -VM $vm -Name KVP-OPENVPN-PRETUNNEL-20261106
            $checkpointId=if($side -eq 'server'){'90cdfe00-15ff-4113-8615-d5c66b6ace3b'}else{'7d15dee1-446c-4d1e-9fd6-4eea5ba3e05d'}
            if(@($checkpoint).Count -ne 1 -or [string]$checkpoint.Id -ne $checkpointId){throw 'Exact rollback checkpoint absent'}
            $credential=if($side -eq 'server'){$sc}else{$wc}
            $sessions[$side]=New-PSSession -VMId $vm.Id -Credential $credential
            $guest=Invoke-Command -Session $sessions[$side] -ArgumentList $side -ScriptBlock {
                param($side)
                $ErrorActionPreference='Stop'
                $script:side=$side;$script:role=if($side -eq 'server'){1}else{2}
                $script:guid=if($side -eq 'server'){'{A0BBD388-0265-45B2-A8DA-2B2713CB8E20}'}else{'{83DA4E99-0737-40EE-82A6-44F0DCBE4F7F}'}
                $script:wire=if($side -eq 'server'){'198.18.20.1'}else{'198.18.20.4'};$script:peer=if($side -eq 'server'){'198.18.20.4'}else{'198.18.20.1'}
                $script:ip="10.253.125.$role";$script:otherIp="10.253.125.$(3-$role)"
                $script:tap=Get-NetAdapter | Where-Object InterfaceGuid -eq $guid
                if($env:COMPUTERNAME -ne $(if($role -eq 1){'WIN-A23GHFAEL9P'}else{'KVP-P10-WPF-05'}) -or -not (Confirm-SecureBootUEFI) -or @($tap).Count -ne 1 -or $tap.Status -ne 'Disconnected'){throw 'Guest/TAP mismatch'}
                if(@(Get-Process openvpn -ErrorAction SilentlyContinue).Count -or @(Get-NetUDPEndpoint | Where-Object LocalPort -eq 31285).Count){throw 'Backend/port occupied'}
                if(@(Get-NetRoute | Where-Object {$_.DestinationPrefix -in @('0.0.0.0/0','::/0') -or $_.DestinationPrefix -like '10.253.125.*'}).Count){throw 'Route conflict'}
                if(@(Get-NetFirewallProfile | Where-Object Enabled -ne 'True').Count -or @(Get-NetFirewallRule | Where-Object Name -like 'KvpRustTunnel-*').Count){throw 'Firewall state conflict'}
                if(@(Get-NetIPAddress -IPAddress $wire -ErrorAction SilentlyContinue).Count -ne 1){throw 'Wire address missing'}
                if(@(Get-NetIPInterface | Where-Object Forwarding -eq 'Enabled').Count){throw 'Forwarding forbidden in this bench'}
                function Snapshot {
                    [ordered]@{
                        Adapters=@(Get-NetAdapter | Sort-Object InterfaceGuid | ForEach-Object {"$($_.InterfaceGuid)|$($_.ifIndex)|$($_.Status)"})
                        Addresses=@(Get-NetIPAddress | Where-Object PrefixOrigin -ne 'WellKnown' | Sort-Object InterfaceIndex,IPAddress | ForEach-Object {"$($_.InterfaceIndex)|$($_.IPAddress)|$($_.PrefixLength)|$($_.PrefixOrigin)"})
                        Routes=@(Get-NetRoute | Sort-Object InterfaceIndex,DestinationPrefix,NextHop | ForEach-Object {"$($_.InterfaceIndex)|$($_.DestinationPrefix)|$($_.NextHop)|$($_.RouteMetric)"})
                        IpInterfaces=@(Get-NetIPInterface | Sort-Object InterfaceIndex,AddressFamily | ForEach-Object {"$($_.InterfaceIndex)|$($_.AddressFamily)|$($_.Dhcp)|$($_.Forwarding)|$($_.InterfaceMetric)"})
                        Firewall=@(Get-NetFirewallRule | Sort-Object Name | ForEach-Object {"$($_.Name)|$($_.Enabled)|$($_.Action)|$($_.Direction)"})
                        Services=@(Get-Service | Where-Object Name -match 'OpenVPN|Kermaria|Kvp' | Sort-Object Name | ForEach-Object {"$($_.Name)|$($_.Status)|$($_.StartType)"})
                    } | ConvertTo-Json -Depth 5 -Compress
                }
                $script:before=Snapshot
                $script:oldDhcp=@{};foreach($family in 'IPv4','IPv6'){$script:oldDhcp[$family]=[string](Get-NetIPInterface -InterfaceIndex $tap.ifIndex -AddressFamily $family).Dhcp}
                $bl=try{@(Get-CimInstance -Namespace root/cimv2/security/MicrosoftVolumeEncryption -ClassName Win32_EncryptableVolume -ErrorAction Stop | Select-Object DriveLetter,ProtectionStatus,ConversionStatus)}catch{[pscustomobject]@{Unavailable=$true;ErrorId=$_.FullyQualifiedErrorId}}
                [pscustomobject]@{Computer=$env:COMPUTERNAME;PowerShellVersion=$PSVersionTable.PSVersion.ToString();SecureBoot=Confirm-SecureBootUEFI;BitLocker=$bl;BitLockerCommands=@(Get-Command Get-BitLockerVolume,manage-bde.exe -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name);TapGuid=[string]$tap.InterfaceGuid;TapIndex=$tap.ifIndex;Utc=[datetime]::UtcNow.ToString('o');BaselineSha256=([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($before)))).Replace('-','')}
            }
            $delta=([datetime]::UtcNow-[datetime]::Parse($guest.Utc).ToUniversalTime()).TotalSeconds
            if([Math]::Abs($delta) -gt 5){throw 'Guest clock offset outside bounded LAB issuance window'}
            $result.Preflight+= [pscustomobject]@{Side=$side;VmId=$id;PrivateSwitches=@($nics | ForEach-Object {[string]$_.SwitchId});CheckpointId=[string]$checkpoint.Id;ClockOffsetSeconds=$delta;Guest=$guest}
        }
        # Both complete read-only preflights precede any new guest file or firewall rule.
        foreach($side in 'server','wpf'){
            $prepared[$side]=Invoke-Command -Session $sessions[$side] -ArgumentList $runId,$payload -ScriptBlock {
                param($runId,$payload)
                $ErrorActionPreference='Stop'
                function Check-PrivateDirectory($directory){
                    if((Get-Item -LiteralPath $directory).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Reparse directory refused'}
                    $allowed=@('S-1-5-18','S-1-5-32-544',[Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
                    foreach($ace in (Get-Acl -LiteralPath $directory).Access){if($ace.AccessControlType -eq 'Allow' -and $ace.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -notin $allowed){throw 'Private directory ACL too broad'}}
                }
                Check-PrivateDirectory $env:LOCALAPPDATA
                $state=Join-Path $env:LOCALAPPDATA 'KvpOpenVpnPolicyState'
                if(-not (Test-Path -LiteralPath $state)){
                    New-Item -ItemType Directory -Path $state -ErrorAction Stop | Out-Null
                    $acl=[Security.AccessControl.DirectorySecurity]::new();$acl.SetAccessRuleProtection($true,$false)
                    foreach($sid in @([Security.Principal.WindowsIdentity]::GetCurrent().User,[Security.Principal.SecurityIdentifier]::new('S-1-5-18'))){$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))}
                    Set-Acl -LiteralPath $state -AclObject $acl
                    [IO.File]::WriteAllBytes((Join-Path $state 'revisions'),[byte[]]@())
                    $secret=[byte[]]::new(32);$rng=[Security.Cryptography.RandomNumberGenerator]::Create();try{$rng.GetBytes($secret);[IO.File]::WriteAllBytes((Join-Path $state 'journal.secret'),$secret)}finally{[Array]::Clear($secret,0,$secret.Length);$rng.Dispose()}
                }
                if((Get-Item -LiteralPath $state).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'State reparse point refused'}
                $expectedSids=@([Security.Principal.WindowsIdentity]::GetCurrent().User.Value,'S-1-5-18')
                foreach($item in $state,(Join-Path $state 'revisions'),(Join-Path $state 'journal.secret')){
                    if((Get-Item -LiteralPath $item).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'State leaf reparse point refused'}
                    if(@((Get-Acl -LiteralPath $item).Access | Where-Object {$_.AccessControlType -ne 'Allow' -or $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -notin $expectedSids}).Count){throw 'State ACL scope refused'}
                }
                $script:root=Join-Path $env:LOCALAPPDATA "KvpRustTunnel-$runId"
                if(Test-Path -LiteralPath $root){throw 'Run directory already exists'}
                [void](New-Item -ItemType Directory -Path $root);Check-PrivateDirectory $root
                $replay=Join-Path $env:LOCALAPPDATA 'KvpOpenVpnRustTunnelUsed'
                if(-not(Test-Path -LiteralPath $replay)){[void](New-Item -ItemType Directory -Path $replay)}
                Check-PrivateDirectory $replay
                foreach($name in $payload.Keys){$path=Join-Path $root $name;[IO.File]::WriteAllBytes($path,[Convert]::FromBase64String($payload[$name].Bytes));if((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $payload[$name].Hash){throw 'Binary transfer mismatch'}}
                $rsa=[Security.Cryptography.RSACng]::new(3072);$cert=$null
                try {
                    $req=[Security.Cryptography.X509Certificates.CertificateRequest]::new("CN=OpenVPN-LAB_ONLY-Rust-$side-$runId",$rsa,[Security.Cryptography.HashAlgorithmName]::SHA256,[Security.Cryptography.RSASignaturePadding]::Pkcs1)
                    $req.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($false,$false,0,$true))
                    $req.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new([Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature -bor [Security.Cryptography.X509Certificates.X509KeyUsageFlags]::KeyEncipherment,$true))
                    $oids=[Security.Cryptography.OidCollection]::new();[void]$oids.Add([Security.Cryptography.Oid]::new($(if($role -eq 1){'1.3.6.1.5.5.7.3.1'}else{'1.3.6.1.5.5.7.3.2'})))
                    $req.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($oids,$true))
                    $cert=$req.CreateSelfSigned([DateTimeOffset]::UtcNow.AddMinutes(-1),[DateTimeOffset]::UtcNow.AddHours(2))
                    $der=$cert.Export([Security.Cryptography.X509Certificates.X509ContentType]::Cert)
                    $script:ownDer=[Convert]::ToBase64String($der)
                    $script:ownHash=([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($der))).Replace('-','').ToLowerInvariant()
                    [IO.File]::WriteAllText((Join-Path $root 'leaf.pem'),"-----BEGIN CERTIFICATE-----`n"+[Convert]::ToBase64String($der,[Base64FormattingOptions]::InsertLineBreaks)+"`n-----END CERTIFICATE-----`n",[Text.Encoding]::ASCII)
                    $bytes=$rsa.Key.Export([Security.Cryptography.CngKeyBlobFormat]::Pkcs8PrivateBlob)
                    try{[IO.File]::WriteAllText((Join-Path $root 'leaf.key'),"-----BEGIN PRIVATE KEY-----`n"+[Convert]::ToBase64String($bytes,[Base64FormattingOptions]::InsertLineBreaks)+"`n-----END PRIVATE KEY-----`n",[Text.Encoding]::ASCII)}finally{[Array]::Clear($bytes,0,$bytes.Length)}
                }finally{if($cert){$cert.Dispose()};$rsa.Dispose()}
                [pscustomobject]@{Side=$side;OwnHash=$ownHash;Role=$role;Root=$root}
            }
        }
        foreach($side in 'server','wpf'){
            $other=if($side -eq 'server'){'wpf'}else{'server'}
            $prepared[$side]=Invoke-Command -Session $sessions[$side] -ArgumentList $prepared[$other].OwnHash,$(if($side -eq 'wpf'){$wpfUdpReceiveBufferBytes}else{0}) -ScriptBlock {
                param($peerHash,$receiveBufferBytes)
                & (Join-Path $root 'kvp-openvpn-tunnel-grant-lab.exe') LAB_ONLY config $role $root $peerHash
                if($LASTEXITCODE -ne 0){throw 'Fixed configuration failed'}
                if($receiveBufferBytes -gt 0){
                    $option="rcvbuf " + $receiveBufferBytes.ToString([Globalization.CultureInfo]::InvariantCulture) + [char]10
                    [IO.File]::AppendAllText((Join-Path $root 'lab.ovpn'),$option,[Text.UTF8Encoding]::new($false))
                }
                [pscustomobject]@{Side=$side;Role=$role;OwnDer=$ownDer;OwnHash=$ownHash;PeerHash=$peerHash;ConfigHash=(Get-FileHash -LiteralPath (Join-Path $root 'lab.ovpn') -Algorithm SHA256).Hash.ToLowerInvariant()}
            }
        }
        $signed=Invoke-Command -Session $sessions.server -ArgumentList $prepared.server,$prepared.wpf,$scenario -ScriptBlock {
            param($server,$wpf,$scenario)
            & (Join-Path $root 'kvp-openvpn-tunnel-grant-lab.exe') LAB_ONLY create $root
            if($LASTEXITCODE -ne 0){throw 'Fixture issuer failed'}
            $now=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
            $bindings=@();$tunnels=@();$records=@{}
            foreach($p in $server,$wpf){
                $nonce=[byte[]]::new(32);$rng=[Security.Cryptography.RandomNumberGenerator]::Create();try{$rng.GetBytes($nonce)}finally{$rng.Dispose()}
                $bindings+=@{certificate_der=@([Convert]::FromBase64String($p.OwnDer) | ForEach-Object {[int]$_});organization_id='LAB_ONLY';hub_id='openvpn-dev';port_id=$p.Role;vlan_id=125;source_mac=@(2,0,0,0,0,$p.Role)}
                $tunnels+=@{provider_id="openvpn-dev-$($p.Role)";hub_id='openvpn-dev';port_id=$p.Role;peer_port_id=(3-$p.Role);certificate_sha256=$p.OwnHash;peer_certificate_sha256=$p.PeerHash;role=$p.Role;image_sha256='02d1f147e58de4e12735d9d4614a40d69a87a4874928b962aa235264fa364ea1';config_sha256=$p.ConfigHash;connected_subnet='10.253.125.0/30';nonce=([BitConverter]::ToString($nonce)).Replace('-','').ToLowerInvariant();issued_at=($now-5);expires_at=($now+$(if($scenario -eq 'LeaseExpiry'){65}else{80}))}
            }
            $policy=@{version=2;lab_only=$true;organization_id='LAB_ONLY';revision=$now;issued_at=($now-5);expires_at=($now+80);max_sessions=2;queue_capacity=4;bindings=$bindings;rules=@(@{organization_id='LAB_ONLY';hub_id='openvpn-dev';from_port=1;to_port=2},@{organization_id='LAB_ONLY';hub_id='openvpn-dev';from_port=2;to_port=1});revoked_subjects=@();openvpn_tunnels=$tunnels}
            function Envelope($policy,$name){
                $text=$policy | ConvertTo-Json -Compress -Depth 12;$file=Join-Path $root "$name.json"
                [IO.File]::WriteAllText($file,$text,[Text.UTF8Encoding]::new($false))
                & (Join-Path $root 'kvp-openvpn-tunnel-grant-lab.exe') LAB_ONLY sign-policy $root $file | Out-Null
                if($LASTEXITCODE -ne 0){throw 'LAB policy signature failed'}
                $sig=[IO.File]::ReadAllBytes([IO.Path]::ChangeExtension($file,'sig'))
                if($scenario -eq 'BadSignature' -or ($scenario -eq 'InvalidRefresh' -and $name -eq 'revoked-policy')){$sig[0]=$sig[0] -bxor 1}
                @{document=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($text));signature=[Convert]::ToBase64String($sig)} | ConvertTo-Json -Compress
            }
            $envelope=Envelope $policy 'active-policy'
            foreach($p in $server,$wpf){$records[$p.Side]=@{Envelope=$envelope;Nonce=$tunnels[$p.Role-1].nonce;Expires=$tunnels[$p.Role-1].expires_at}}
            $policy.revision++;$policy.revoked_subjects=@($server.OwnHash,$wpf.OwnHash);$policy.openvpn_tunnels=@()
            $revoked=Envelope $policy 'revoked-policy'
            [pscustomobject]@{Records=$records;RevokedEnvelope=$revoked;Anchor=[Convert]::ToBase64String([IO.File]::ReadAllBytes((Join-Path $root 'anchor.pub')));Authority='LAB signer of real Kermaria v2 policy; no control-plane session or independent anchor'}
        }
        $result.Admission=$signed
        foreach($side in 'server','wpf'){
            Invoke-Command -Session $sessions[$side] -ArgumentList $signed.Records[$side],$signed.Anchor,$scenario,$runId -ScriptBlock {
                param($record,$anchor,$scenario,$runId)
                [IO.File]::WriteAllText((Join-Path $root 'current-policy.json'),$record.Envelope,[Text.UTF8Encoding]::new($false))
                $anchorPath=Join-Path $root 'trusted-anchor.pub';[IO.File]::WriteAllBytes($anchorPath,[Convert]::FromBase64String($anchor))
                if($scenario -eq 'Replay'){[IO.File]::WriteAllText((Join-Path (Join-Path $env:LOCALAPPDATA 'KvpOpenVpnRustTunnelUsed') $record.Nonce),'1')}
                $script:rulePrefix="KvpRustTunnel-$runId-$side"
                $exe='C:\Program Files\OpenVPN\bin\openvpn.exe'
                if($scenario -notin @('BadSignature','Replay')){
                    New-NetFirewallRule -Name "$rulePrefix-udp" -DisplayName "LAB_ONLY Rust tunnel $runId $side" -Direction Inbound -Action Allow -Profile Any -Protocol UDP -LocalAddress $wire -RemoteAddress $peer -LocalPort 31285 -RemotePort 31285 -Program $exe -InterfaceAlias (Get-NetIPAddress -IPAddress $wire).InterfaceAlias | Out-Null
                    New-NetFirewallRule -Name "$rulePrefix-icmp" -DisplayName "LAB_ONLY Rust ICMP $runId $side" -Direction Inbound -Action Allow -Profile Any -Protocol ICMPv4 -IcmpType 8 -LocalAddress $ip -RemoteAddress $otherIp -InterfaceAlias $tap.Name | Out-Null
                }
                $si=[Diagnostics.ProcessStartInfo]::new();$si.FileName=Join-Path $root 'kvp-openvpn-windows-tunnel-lab.exe';$si.Arguments="LAB_ONLY `"$root`" `"$anchorPath`" policy-v2";$si.UseShellExecute=$false;$si.CreateNoWindow=$true;$si.RedirectStandardInput=$true;$si.RedirectStandardOutput=$true;$si.RedirectStandardError=$true
                $script:startupInfo=$si;$script:grantExpires=[long]$record.Expires
                $script:controller=[Diagnostics.Process]::Start($si)
                $script:out=$controller.StandardOutput.ReadToEndAsync();$script:err=$controller.StandardError.ReadToEndAsync()
                [pscustomobject]@{Side=$side;ControllerPid=$controller.Id;Expires=$record.Expires}
            } | Out-Null
        }
        $activeWatch=[Diagnostics.Stopwatch]::StartNew()
        $sampleTimes=if($scenario -in @('BadSignature','Replay')){@(3)}elseif($scenario -in @('Revoke','InvalidRefresh')){@(20)}else{@(20,45)}
        foreach($sampleAt in $sampleTimes){
          while($activeWatch.Elapsed.TotalSeconds -lt $sampleAt){Start-Sleep -Milliseconds 200}
          $result.Native+=@(foreach($side in 'server','wpf'){
            Invoke-Command -Session $sessions[$side] -ArgumentList $scenario,$sampleAt -ScriptBlock {
                param($scenario,$sampleAt)
                $ErrorActionPreference='Stop'
                $concurrent=$null
                if($scenario -eq 'Positive' -and $sampleAt -eq 20){
                    $again=[Diagnostics.Process]::Start($startupInfo);$again.StandardInput.Close()
                    $ao=$again.StandardOutput.ReadToEndAsync();$ae=$again.StandardError.ReadToEndAsync()
                    if(-not $again.WaitForExit(5000)){throw 'Concurrent admission timeout'}
                    $concurrent=[pscustomobject]@{ExitCode=$again.ExitCode;AlreadyExists=(($ao.GetAwaiter().GetResult()+$ae.GetAwaiter().GetResult()) -match 'error=AlreadyExists');OwnerStillRunning=(-not $controller.HasExited)}
                    $again.Dispose()
                }
                $si=[Diagnostics.ProcessStartInfo]::new();$si.FileName="$env:SystemRoot\System32\PING.EXE";$si.Arguments="-4 -n 3 -w 1000 -S $ip $otherIp";$si.UseShellExecute=$false;$si.CreateNoWindow=$true;$si.RedirectStandardOutput=$true;$si.RedirectStandardError=$true
                $p=[Diagnostics.Process]::Start($si);try{if(-not $p.WaitForExit(10000)){$p.Kill();throw 'Ping timeout'};$ping=$p.StandardOutput.ReadToEnd();$code=$p.ExitCode}finally{$p.Dispose()}
                [pscustomobject]@{Side=$side;Concurrent=$concurrent;SampleAfterSeconds=$sampleAt;Utc=[datetime]::UtcNow.ToString('o');ControllerPid=$controller.Id;ControllerStartUtc=$controller.StartTime.ToUniversalTime().ToString('o');ControllerRuntimeMilliseconds=[Math]::Round(([datetime]::UtcNow-$controller.StartTime.ToUniversalTime()).TotalMilliseconds);ControllerExited=$controller.HasExited;PingSource=$ip;PingTarget=$otherIp;PingExit=$code;PingReplies=[regex]::Matches($ping,'TTL=').Count;Tap=@(Get-NetAdapter -InterfaceIndex $tap.ifIndex | Select-Object InterfaceGuid,ifIndex,Status);Addresses=@(Get-NetIPAddress -InterfaceIndex $tap.ifIndex | Select-Object IPAddress,PrefixLength);Routes=@(Get-NetRoute | Where-Object DestinationPrefix -like '10.253.125.*' | Select-Object InterfaceIndex,DestinationPrefix,NextHop);OpenVpn=@(Get-CimInstance Win32_Process -Filter "Name='openvpn.exe'" | Select-Object ProcessId,ParentProcessId)}
            }
          })
            if($scenario -notin @('BadSignature','Replay') -and @($result.Native | Where-Object ControllerExited -eq $true).Count){throw 'Controller exited before requested sample'}
        }
        if($scenario -in @('Revoke','InvalidRefresh')){
            $result.Revocation=@(foreach($side in 'server','wpf'){
                Invoke-Command -Session $sessions[$side] -ArgumentList $signed.RevokedEnvelope -ScriptBlock {
                    param($envelope)
                    $start=[datetime]::UtcNow
                    $temporary=Join-Path $root 'next-policy.json';$current=Join-Path $root 'current-policy.json'
                    [IO.File]::WriteAllText($temporary,$envelope,[Text.UTF8Encoding]::new($false))
                    $published=$false
                    # Windows PowerShell 5.1 convertit $null en chaîne vide pour
                    # ce paramètre .NET string ; NullString transmet un vrai null.
                    for($i=0;$i -lt 100;$i++){try{[IO.File]::Replace($temporary,$current,[System.Management.Automation.Language.NullString]::Value);$published=$true;break}catch [IO.IOException]{Start-Sleep -Milliseconds 20}}
                    if(-not $published){throw 'Atomic policy publication unavailable'}
                    if(-not $controller.WaitForExit(12000)){throw 'Policy change did not stop controller'}
                    [pscustomobject]@{Side=$side;PublishedUtc=$start.ToString('o');ExitUtc=$controller.ExitTime.ToUniversalTime().ToString('o');ExitCode=$controller.ExitCode;ElapsedMilliseconds=[Math]::Round(($controller.ExitTime.ToUniversalTime()-$start).TotalMilliseconds);OpenVpnRemaining=@(Get-Process openvpn -ErrorAction SilentlyContinue).Count;TunnelAddresses=@(Get-NetIPAddress -InterfaceIndex $tap.ifIndex | Where-Object IPAddress -like '10.253.125.*' | Select-Object IPAddress,PrefixLength)}
                }
            })
        }
        if($scenario -eq 'LeaseExpiry'){
            # Aucune commande stop : attendre le contrÃƒÂ´leur lui-mÃƒÂªme et observer le retrait.
            $result.Expiry=@(foreach($side in 'server','wpf'){
                Invoke-Command -Session $sessions[$side] -ScriptBlock {
                    $remaining=[Math]::Max(1,($grantExpires-[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()+6)*1000)
                    if(-not $controller.WaitForExit([int][Math]::Min(55000,$remaining))){throw 'Lease failed to stop controller'}
                    $si=[Diagnostics.ProcessStartInfo]::new();$si.FileName="$env:SystemRoot\System32\PING.EXE";$si.Arguments="-4 -n 1 -w 1000 -S $ip $otherIp";$si.UseShellExecute=$false;$si.CreateNoWindow=$true;$si.RedirectStandardOutput=$true;$si.RedirectStandardError=$true
                    $p=[Diagnostics.Process]::Start($si);try{if(-not $p.WaitForExit(5000)){$p.Kill();throw 'Post-expiry ping timeout'};$ping=$p.StandardOutput.ReadToEnd();$code=$p.ExitCode}finally{$p.Dispose()}
                    [pscustomobject]@{Side=$side;Utc=[datetime]::UtcNow.ToString('o');GrantExpires=$grantExpires;ExitedWithoutStop=$controller.HasExited;ExitCode=$controller.ExitCode;PingReplies=[regex]::Matches($ping,'TTL=').Count;PingExit=$code;OpenVpnRemaining=@(Get-Process openvpn -ErrorAction SilentlyContinue).Count;TunnelAddresses=@(Get-NetIPAddress -InterfaceIndex $tap.ifIndex | Where-Object IPAddress -like '10.253.125.*' | Select-Object IPAddress,PrefixLength)}
                }
            })
        }
    }catch{$result.Failure=[pscustomobject]@{Category=[string]$_.CategoryInfo.Category;ErrorId=$_.FullyQualifiedErrorId;Line=$_.InvocationInfo.ScriptLineNumber;Type=$_.Exception.GetType().FullName}}
    finally {
        $result.Teardown=@(foreach($side in 'wpf','server'){
            if(-not $sessions.ContainsKey($side)){continue}
            try{
                Invoke-Command -Session $sessions[$side] -ScriptBlock {
                    $ErrorActionPreference='Stop'
                    $markers=@();$exit=$null;$replayExit=$null;$replayMarkers=@();$stopRequestedUtc=$null;$exitUtc=$null;$runtimeMilliseconds=$null
                    if($controller){
                        if(-not $controller.HasExited){$stopRequestedUtc=[datetime]::UtcNow.ToString('o');$controller.StandardInput.WriteLine('stop');$controller.StandardInput.Flush()}
                        if(-not $controller.WaitForExit(12000)){throw 'Rust stop failed; no cleanup with live owner'}
                        $exit=$controller.ExitCode
                        $exitUtc=$controller.ExitTime.ToUniversalTime().ToString('o')
                        $runtimeMilliseconds=[Math]::Round(($controller.ExitTime-$controller.StartTime).TotalMilliseconds)
                        $markers=@(($out.GetAwaiter().GetResult()+"`n"+$err.GetAwaiter().GetResult()) -split "`r?`n" | Where-Object {$_ -match '^LAB_ONLY [a-z][a-z0-9_]*=[a-zA-Z0-9_= .]+$'})
                        $controller.Dispose()
                    }
                    if(@(Get-Process openvpn -ErrorAction SilentlyContinue).Count){throw 'Backend remains; cleanup refused'}
                    # RÃƒÂ©utilisation rÃƒÂ©elle des mÃƒÂªmes octets signÃƒÂ©s aprÃƒÂ¨s consommation,
                    # si le bail est encore valide. Aucun nouveau nonce ni nouvelle clÃƒÂ©.
                    if($scenario -eq 'Positive' -and $markers -match '^LAB_ONLY held_released_by_rust=true ' -and [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() -lt $grantExpires){
                        $again=[Diagnostics.Process]::Start($startupInfo)
                        $again.StandardInput.Close()
                        $ao=$again.StandardOutput.ReadToEndAsync();$ae=$again.StandardError.ReadToEndAsync()
                        if(-not $again.WaitForExit(5000)){throw 'Replay process deadline exceeded'}
                        $replayExit=$again.ExitCode
                        $replayMarkers=@(($ao.GetAwaiter().GetResult()+"`n"+$ae.GetAwaiter().GetResult()) -split "`r?`n" | Where-Object {$_ -match '^LAB_ONLY [a-z][a-z0-9_]*=[a-zA-Z0-9_= .]+$'})
                        $again.Dispose()
                        if($replayExit -ne 1 -or $replayMarkers -notcontains 'LAB_ONLY rust_tunnel=failed error=AlreadyExists' -or @(Get-Process openvpn -ErrorAction SilentlyContinue).Count){throw 'Consumed grant replay was not refused'}
                    }
                    foreach($suffix in 'udp','icmp'){
                        if(-not $rulePrefix){continue}
                        $r=Get-NetFirewallRule -Name "$rulePrefix-$suffix" -ErrorAction SilentlyContinue
                        if($r){
                            $a=$r | Get-NetFirewallAddressFilter;$p=$r | Get-NetFirewallPortFilter;$f=$r | Get-NetFirewallInterfaceFilter;$app=$r | Get-NetFirewallApplicationFilter
                            $local=if($suffix -eq 'udp'){$wire}else{$ip};$remote=if($suffix -eq 'udp'){$peer}else{$otherIp}
                            if($r.Action -ne 'Allow' -or $r.Direction -ne 'Inbound' -or @($a.LocalAddress).Count -ne 1 -or $a.LocalAddress -ne $local -or @($a.RemoteAddress).Count -ne 1 -or $a.RemoteAddress -ne $remote){throw 'Firewall ownership lost'}
                            if($suffix -eq 'udp'){if($p.Protocol -ne 'UDP' -or $p.LocalPort -ne '31285' -or $p.RemotePort -ne '31285' -or $app.Program -ne 'C:\Program Files\OpenVPN\bin\openvpn.exe' -or $f.InterfaceAlias -ne (Get-NetIPAddress -IPAddress $wire).InterfaceAlias){throw 'UDP ownership lost'}}
                            elseif($p.Protocol -ne 'ICMPv4' -or $p.IcmpType -notin @('8','8:*') -or $f.InterfaceAlias -ne $tap.Name){throw 'ICMP ownership lost'}
                            $r | Remove-NetFirewallRule
                        }
                    }
                    $current=Get-NetAdapter -InterfaceIndex $tap.ifIndex
                    if($current.InterfaceGuid -ne $guid -or $current.Status -ne 'Disconnected'){throw 'TAP ownership/state lost'}
                    if(@(Get-NetIPAddress -InterfaceIndex $tap.ifIndex | Where-Object IPAddress -like '10.253.125.*').Count){throw 'Tunnel address remains; no inferred cleanup'}
                    foreach($family in 'IPv4','IPv6'){
                        $interface=Get-NetIPInterface -InterfaceIndex $tap.ifIndex -AddressFamily $family
                        if([string]$interface.Dhcp -ne $oldDhcp[$family]){Set-NetIPInterface -InterfaceIndex $tap.ifIndex -AddressFamily $family -Dhcp $oldDhcp[$family]}
                    }
                    if($root -and (Test-Path -LiteralPath $root)){
                        if((Get-Item -LiteralPath $root).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Run directory replaced'}
                        foreach($name in 'leaf.key','leaf.pem','lab.ovpn','issuer.pk8','grant.json','grant.sig','server-grant.json','server-grant.sig','wpf-grant.json','wpf-grant.sig','current-policy.json','active-policy.json','active-policy.sig','revoked-policy.json','revoked-policy.sig','next-policy.json'){$file=Join-Path $root $name;if(Test-Path -LiteralPath $file){Remove-Item -LiteralPath $file -Force}}
                    }
                    $diagnostics=@()
                    if($root -and (Test-Path -LiteralPath (Join-Path $root 'runtime.log'))){
                        $log=Get-Item -LiteralPath (Join-Path $root 'runtime.log');if($log.Length -gt 1048576){throw 'Runtime log bound exceeded'}
                        $text=[IO.File]::ReadAllText($log.FullName)
                        $patterns=@{Tls13='Control Channel: TLSv1\.3';Aes256Gcm='Data Channel:.*AES-256-GCM';Initialization='Initialization Sequence Completed';TapMissing="Adapter .*not found|TAP-Windows adapter .*not found";Fatal='Exiting due to fatal error';TlsError='TLS Error';TapOpened='TAP-Windows6 device .* opened';Subnet='TUN subnet mode';KeyMismatch='key values mismatch';OptionsError='Options error:'}
                        foreach($name in $patterns.Keys){if($text -match $patterns[$name]){$diagnostics+=$name}}
                    }
                    $postStop=$null
                    if($controller -and $scenario -in @('Positive','Revoke','InvalidRefresh','LeaseExpiry')){
                        $psi=[Diagnostics.ProcessStartInfo]::new();$psi.FileName="$env:SystemRoot\System32\PING.EXE";$psi.Arguments="-4 -n 1 -w 1000 -S $ip $otherIp";$psi.UseShellExecute=$false;$psi.CreateNoWindow=$true;$psi.RedirectStandardOutput=$true;$psi.RedirectStandardError=$true
                        $probe=[Diagnostics.Process]::Start($psi)
                        try{
                            if(-not $probe.WaitForExit(5000)){$probe.Kill();throw 'Post-stop ping timeout'}
                            $reply=$probe.StandardOutput.ReadToEnd()
                            $postStop=[pscustomobject]@{Source=$ip;Target=$otherIp;ExitCode=$probe.ExitCode;Replies=[regex]::Matches($reply,'TTL=').Count;TunnelRoutes=@(Get-NetRoute | Where-Object DestinationPrefix -like '10.253.125.*').Count}
                        }finally{$probe.Dispose()}
                    }
                    $after=Snapshot
                    [pscustomobject]@{Side=$side;ExitCode=$exit;StopRequestedUtc=$stopRequestedUtc;ExitedUtc=$exitUtc;ControllerRuntimeMilliseconds=$runtimeMilliseconds;Markers=$markers;RuntimeDiagnostics=$diagnostics;ReplayExitCode=$replayExit;ReplayMarkers=$replayMarkers;PostStop=$postStop;ActiveMarkerRemaining=(Test-Path -LiteralPath (Join-Path $env:LOCALAPPDATA 'KvpOpenVpnPolicyState/active'));BaselineRestored=($before -ceq $after);OpenVpnRemaining=@(Get-Process openvpn -ErrorAction SilentlyContinue).Count;PrivateKeyRemaining=($root -and (Test-Path -LiteralPath (Join-Path $root 'leaf.key')));IssuerKeyRemaining=($root -and (Test-Path -LiteralPath (Join-Path $root 'issuer.pk8')));SecureBoot=Confirm-SecureBootUEFI;Before=$before;After=$after}
                }
            }catch{[pscustomobject]@{Side=$side;CleanupFailed=$true;ErrorId=$_.FullyQualifiedErrorId;Line=$_.InvocationInfo.ScriptLineNumber}}
        })
        foreach($session in $sessions.Values){Remove-PSSession -Session $session}
    }
    $result.BinaryHashes=@{};foreach($name in $payload.Keys){$result.BinaryHashes[$name]=$payload[$name].Hash}
    if($wpfUdpReceiveBufferBytes -gt 0){
        $bufferSamples=@(foreach($row in $result.Teardown | Where-Object Side -eq 'wpf'){
            foreach($marker in $row.Markers){
                if($marker -match '^LAB_ONLY udp_receive_buffer_requested=(\d+) udp_receive_buffer_previous=(\d+) udp_receive_buffer_effective=(\d+)$'){
                    [pscustomobject]@{RequestedBytes=[int]$Matches[1];PreviousBytes=[int]$Matches[2];EffectiveBytes=[int]$Matches[3]}
                }
            }
        })
        $result.WpfUdpReceiveBuffer=$bufferSamples
        if($scenario -eq 'Positive' -and !$result.Failure -and
            ($bufferSamples.Count -ne 1 -or $bufferSamples[0].RequestedBytes -ne $wpfUdpReceiveBufferBytes -or
             $bufferSamples[0].EffectiveBytes -lt $wpfUdpReceiveBufferBytes -or $bufferSamples[0].EffectiveBytes -gt 2097152)){
            $result.Failure='Bounded UDP receive buffer was not observed on the authorized WPF socket'
        }
    }
    [pscustomobject]$result
} | Select-Object * -ExcludeProperty PSComputerName,RunspaceId,PSShowComputerName
