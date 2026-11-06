# Banc opérateur Windows, sans admission produit. Ne charge aucun module invité.
# Les credentials existants sont des paramètres en mémoire, jamais persistés.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('LAB_ONLY')][string]$Scope,
    [Parameter(Mandatory)][ValidateSet('02','03','04','05')][string]$RunNumber,
    [ValidateSet('Positive','WrongServerPin')][string]$Scenario='Positive',
    [Parameter(Mandatory)][pscredential]$WpfCredential,
    [Parameter(Mandatory)][pscredential]$ServerCredential
)
$ErrorActionPreference='Stop'
Invoke-Command -ComputerName KERMARIA-SRV-01.home.bzh -ArgumentList $WpfCredential,$ServerCredential,$RunNumber,$Scenario -ScriptBlock {
    param($wc,$sc,$runNumber,$scenario)
    $ErrorActionPreference='Stop'
    $sessions=@{}; $prepared=@{}; $launched=@{}; $results=[ordered]@{}
    $ids=@{wpf='f3449f28-bf6d-44e1-9041-d376dcfae087';server='c31f4734-7a60-4851-8925-a4c70175a0e1'}
    $results.RunNumber=$runNumber; $results.Scenario=$scenario
    $names=@{wpf='KVP-P10-WPF-NATIVE-20261105';server='KVP-P10-SERVER'}
    try {
        foreach($side in 'server','wpf'){
            $vm=Get-VM -Name $names[$side]
            if([string]$vm.Id -ne $ids[$side] -or $vm.State -ne 'Running'){throw 'VM identity/state mismatch'}
            $nics=@(Get-VMNetworkAdapter -VM $vm)
            if($nics.Count -ne $(if($side -eq 'wpf'){1}else{2})){throw 'Unexpected topology'}
            foreach($nic in $nics){if((Get-VMSwitch -Id $nic.SwitchId).SwitchType -ne 'Private'){throw 'Non-private switch'}}
            if(@($nics | Where-Object SwitchId -eq 'f0e42b40-096d-4807-aa63-e3dc077f5a96').Count -ne 1){throw 'Common switch missing'}
            if((Get-VMFirmware -VM $vm).SecureBoot -ne 'On'){throw 'Secure Boot changed'}
            $checkpoint=Get-VMSnapshot -VM $vm -Name 'KVP-OPENVPN-PRETUNNEL-20261106'
            if(-not $checkpoint){throw 'Pre-tunnel checkpoint missing'}
            $credential=if($side -eq 'wpf'){$wc}else{$sc}
            $sessions[$side]=New-PSSession -VMId $vm.Id -Credential $credential
            $prepared[$side]=Invoke-Command -Session $sessions[$side] -ArgumentList $side,$runNumber -ScriptBlock {
                param($side,$runNumber)
                $ErrorActionPreference='Stop'
                $exe='C:\Program Files\OpenVPN\bin\openvpn.exe'
                $expectedComputer=if($side -eq 'wpf'){'KVP-P10-WPF-05'}else{'WIN-A23GHFAEL9P'}
                $wire=if($side -eq 'wpf'){'198.18.20.4'}else{'198.18.20.1'}
                $peer=if($side -eq 'wpf'){'198.18.20.1'}else{'198.18.20.4'}
                $tapGuid=if($side -eq 'wpf'){'{83DA4E99-0737-40EE-82A6-44F0DCBE4F7F}'}else{'{A0BBD388-0265-45B2-A8DA-2B2713CB8E20}'}
                $tap=@(Get-NetAdapter | Where-Object InterfaceGuid -eq $tapGuid)
                if($env:COMPUTERNAME -ne $expectedComputer -or $tap.Count -ne 1 -or $tap[0].Status -ne 'Disconnected'){throw 'Guest/TAP mismatch'}
                if(-not (Confirm-SecureBootUEFI)){throw 'Secure Boot off'}
                if((Get-AuthenticodeSignature -LiteralPath $exe).Status -ne 'Valid' -or
                   (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash -ne '02D1F147E58DE4E12735D9D4614A40D69A87A4874928B962AA235264FA364EA1'){throw 'Image mismatch'}
                if(@(Get-Process -Name openvpn -ErrorAction SilentlyContinue).Count -ne 0){throw 'OpenVPN already running'}
                if(@(Get-NetRoute | Where-Object DestinationPrefix -in @('0.0.0.0/0','::/0')).Count){throw 'Default route exists'}
                if(@(Get-NetIPAddress -IPAddress $wire -ErrorAction SilentlyContinue).Count -ne 1){throw 'Wire address missing'}
                if(@(Get-NetRoute -AddressFamily IPv4 | Where-Object DestinationPrefix -like '10.253.*').Count){throw 'Tunnel address space occupied'}
                if(@(Get-NetUDPEndpoint | Where-Object LocalPort -eq 31285).Count){throw 'UDP port occupied'}
                if(@(Get-NetFirewallProfile | Where-Object Enabled -ne 'True').Count){throw 'Firewall disabled'}
                if(@(Get-NetFirewallRule | Where-Object Name -like 'KvpOvpnNative20261106-*').Count){throw 'Task firewall rules already exist'}
                $principal=[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
                $allowed=@('S-1-5-18','S-1-5-32-544',$principal)
                $parent=$env:LOCALAPPDATA
                if((Get-Item -LiteralPath $parent).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Reparse task parent'}
                foreach($ace in (Get-Acl -LiteralPath $parent).Access){
                    if($ace.AccessControlType -eq 'Allow' -and $ace.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value -notin $allowed){throw 'Task parent ACL too broad'}
                }
                $root=Join-Path $parent "KvpOpenVpnNative20261106-$runNumber"
                if(Test-Path -LiteralPath $root){throw 'Task directory already exists'}
                # Only this new directory can hold private data. Inherit the verified ACL.
                [void](New-Item -ItemType Directory -Path $root)
                $rsa=$null; $cert=$null
                try {
                    $rsa=[System.Security.Cryptography.RSACng]::new(3072)
                    $req=[System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
                        "CN=OpenVPN-LAB_ONLY-$side-20261106",$rsa,
                        [System.Security.Cryptography.HashAlgorithmName]::SHA256,
                        [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
                    $req.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($false,$false,0,$true))
                    $req.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new(
                        [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature -bor [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::KeyEncipherment,$true))
                    $oids=[System.Security.Cryptography.OidCollection]::new()
                    [void]$oids.Add([System.Security.Cryptography.Oid]::new($(if($side -eq 'server'){'1.3.6.1.5.5.7.3.1'}else{'1.3.6.1.5.5.7.3.2'})))
                    $req.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($oids,$true))
                    $cert=$req.CreateSelfSigned([DateTimeOffset]::UtcNow.AddMinutes(-1),[DateTimeOffset]::UtcNow.AddHours(2))
                    $der=$cert.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Cert)
                    $sha=[System.Security.Cryptography.SHA256]::Create()
                    try{$pin=([BitConverter]::ToString($sha.ComputeHash($der))).Replace('-',':')}finally{$sha.Dispose()}
                    $keyBytes=$rsa.Key.Export([System.Security.Cryptography.CngKeyBlobFormat]::Pkcs8PrivateBlob)
                    try {
                        $keyPem="-----BEGIN PRIVATE KEY-----`n"+[Convert]::ToBase64String($keyBytes,[Base64FormattingOptions]::InsertLineBreaks)+"`n-----END PRIVATE KEY-----`n"
                        [IO.File]::WriteAllText((Join-Path $root 'leaf.key'),$keyPem,[Text.Encoding]::ASCII)
                    } finally {if($keyBytes){[Array]::Clear($keyBytes,0,$keyBytes.Length)}; $keyPem=$null}
                    [IO.File]::WriteAllText((Join-Path $root 'leaf.pem'),"-----BEGIN CERTIFICATE-----`n"+[Convert]::ToBase64String($der,[Base64FormattingOptions]::InsertLineBreaks)+"`n-----END CERTIFICATE-----`n",[Text.Encoding]::ASCII)
                    [pscustomobject]@{Side=$side;Pin=$pin;NotAfter=$cert.NotAfter.ToUniversalTime().ToString('o');TapIndex=$tap[0].ifIndex;Wire=$wire;Peer=$peer;DirectoryCreated=$true}
                } finally {if($cert){$cert.Dispose()};if($rsa){$rsa.Dispose()}}
            }
        }
        $results.Identities=@($prepared.server,$prepared.wpf | Select-Object Side,Pin,NotAfter,TapIndex,Wire,Peer)
        foreach($side in 'server','wpf'){
            $other=if($side -eq 'server'){'wpf'}else{'server'}
            $pin=$prepared[$other].Pin
            if($scenario -eq 'WrongServerPin' -and $side -eq 'wpf'){$pin=((1..32 | ForEach-Object {'00'}) -join ':')}
            $launched[$side]=Invoke-Command -Session $sessions[$side] -ArgumentList $side,$pin,$runNumber -ScriptBlock {
                param($side,$pin,$runNumber)
                $ErrorActionPreference='Stop'
                if($pin -notmatch '^([0-9A-F]{2}:){31}[0-9A-F]{2}$'){throw 'Invalid peer pin'}
                $root=Join-Path $env:LOCALAPPDATA "KvpOpenVpnNative20261106-$runNumber"
                $exe='C:\Program Files\OpenVPN\bin\openvpn.exe'
                $wire=if($side -eq 'server'){'198.18.20.1'}else{'198.18.20.4'}
                $peer=if($side -eq 'server'){'198.18.20.4'}else{'198.18.20.1'}
                $ip=if($side -eq 'server'){'10.253.125.1'}else{'10.253.125.2'}
                $otherIp=if($side -eq 'server'){'10.253.125.2'}else{'10.253.125.1'}
                $wireAlias=(Get-NetIPAddress -IPAddress $wire).InterfaceAlias
                New-NetFirewallRule -Name "KvpOvpnNative20261106-$side-udp" -DisplayName "LAB_ONLY OpenVPN native $side UDP" -Direction Inbound -Action Allow -Profile Any -Protocol UDP -LocalAddress $wire -RemoteAddress $peer -LocalPort 31285 -RemotePort 31285 -Program $exe -InterfaceAlias $wireAlias | Out-Null
                New-NetFirewallRule -Name "KvpOvpnNative20261106-$side-icmp" -DisplayName "LAB_ONLY OpenVPN native $side ICMP" -Direction Inbound -Action Allow -Profile Any -Protocol ICMPv4 -IcmpType 8 -LocalAddress $ip -RemoteAddress $otherIp -InterfaceAlias 'OpenVPN TAP-Windows6' | Out-Null
                $mode=if($side -eq 'server'){"tls-server`ndh none`nremote-cert-tls client"}else{"tls-client`nremote-cert-tls server"}
                $event="Global\KvpOvpnNative20261106-$side"
                $configEvent=$event.Replace('\','\\')
                $config=@"
# LAB_ONLY - ephemeral operator bench, no Kermaria admission
dev tun
dev-node "OpenVPN TAP-Windows6"
windows-driver tap-windows6
disable-dco
topology subnet
proto udp4
local $wire
lport 31285
remote $peer 31285
$mode
ifconfig $ip 255.255.255.252
ip-win32 dynamic
route-noexec
tls-version-min 1.3
tls-version-max 1.3
peer-fingerprint $pin
cert leaf.pem
key leaf.key
data-ciphers AES-256-GCM
allow-compression no
script-security 1
reneg-sec 0
tls-exit
hand-window 20
ping 2
ping-exit 15
verb 3
log runtime.log
service $configEvent 0
"@
                [IO.File]::WriteAllText((Join-Path $root 'lab.ovpn'),$config,[Text.Encoding]::ASCII)
                # Fixed executable and arguments. Never use auto-start config directories.
                $p=Start-Process -FilePath $exe -WorkingDirectory $root -ArgumentList '--config lab.ovpn' -WindowStyle Hidden -PassThru
                [pscustomobject]@{ProcessId=$p.Id;StartTicks=$p.StartTime.ToUniversalTime().Ticks;Event=$event}
            }
        }
        # Bounded native observation; no raw log crosses the guest boundary.
        Start-Sleep -Seconds 25
        $results.Native=@(foreach($side in 'server','wpf'){
            Invoke-Command -Session $sessions[$side] -ArgumentList $side,$runNumber -ScriptBlock {
                param($side,$runNumber)
                $ErrorActionPreference='Stop'
                $root=Join-Path $env:LOCALAPPDATA "KvpOpenVpnNative20261106-$runNumber"
                # OpenVPN keeps the log open for writing. Observe a bounded snapshot
                # with read/write sharing, without requesting a write handle.
                $text=''
                $logPath=Join-Path $root 'runtime.log'
                if(Test-Path -LiteralPath $logPath){
                    $fs=[IO.FileStream]::new($logPath,[IO.FileMode]::Open,[IO.FileAccess]::Read,([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
                    try {
                        if($fs.Length -gt 1048576){throw 'Log snapshot too large'}
                        $buffer=[byte[]]::new([int]$fs.Length)
                        $offset=0
                        while($offset -lt $buffer.Length){$n=$fs.Read($buffer,$offset,$buffer.Length-$offset);if($n -eq 0){break};$offset+=$n}
                        $text=[Text.Encoding]::UTF8.GetString($buffer,0,$offset)
                    } finally {$fs.Dispose()}
                }
                $target=if($side -eq 'server'){'10.253.125.2'}else{'10.253.125.1'}
                $source=if($side -eq 'server'){'10.253.125.1'}else{'10.253.125.2'}
                $addresses=@(Get-NetIPAddress | Where-Object IPAddress -like '10.253.125.*' | Select-Object InterfaceIndex,IPAddress,PrefixLength)
                $si=[Diagnostics.ProcessStartInfo]::new()
                $si.FileName="$env:SystemRoot\System32\PING.EXE"
                $si.Arguments="-4 -n 3 -w 1000 -S $source $target"
                $si.UseShellExecute=$false; $si.CreateNoWindow=$true
                $si.RedirectStandardOutput=$true; $si.RedirectStandardError=$true
                $p=[Diagnostics.Process]::Start($si)
                try {
                    if(-not $p.WaitForExit(10000)){$p.Kill();throw 'ICMP observer timeout'}
                    $ping=$p.StandardOutput.ReadToEnd();$pingError=$p.StandardError.ReadToEnd();$pingExit=$p.ExitCode
                } finally {$p.Dispose()}
                [pscustomobject]@{Side=$side;ObservedAtUtc=[datetime]::UtcNow.ToString('o')
                    InitializationCompleted=$text.Contains('Initialization Sequence Completed')
                    Tls13ControlChannel=($text -match 'Control Channel: TLSv1\.3')
                    Aes256Gcm=($text -match "Data Channel:.*AES-256-GCM")
                    TunSubnetConfigured=($text -match 'TUN subnet mode')
                    PinVerificationFailed=($text -match 'fingerprint.*(mismatch|fail)|VERIFY.*(ERROR|FAIL)')
                    OptionsError=($text -match 'Options error:');FatalError=($text -match 'Exiting due to fatal error')
                    PingSource=$source;PingTarget=$target;PingRequests=3
                    PingExit=$pingExit;PingReplies=[regex]::Matches($ping,'TTL=').Count;PingStderrPresent=($pingError.Length -gt 0)
                    Addresses=$addresses
                    Routes=@(Get-NetRoute | Sort-Object InterfaceIndex,DestinationPrefix | Select-Object DestinationPrefix,InterfaceIndex,NextHop,RouteMetric)
                    Tap=@(Get-NetAdapter -Name 'OpenVPN TAP-Windows6' | Select-Object InterfaceGuid,ifIndex,Status)
                    Udp=@(Get-NetUDPEndpoint | Where-Object LocalPort -eq 31285 | Select-Object LocalAddress,LocalPort,OwningProcess)
                    KermariaConnection='NotObserved';ProductAdmission=$false}
            }
        })
    } catch {
        # No retry on a policy refusal (nor any automatic re-run at all).
        $results.Failure=[pscustomobject]@{Category=[string]$_.CategoryInfo.Category;Type=$_.Exception.GetType().FullName;ErrorId=$_.FullyQualifiedErrorId;Line=$_.InvocationInfo.ScriptLineNumber}
    } finally {
        $results.Teardown=@(foreach($side in 'wpf','server'){
            if(-not $sessions.ContainsKey($side)){continue}
            try {
                $lease=$launched[$side]
                Invoke-Command -Session $sessions[$side] -ArgumentList $side,$lease,$runNumber -ScriptBlock {
                    param($side,$lease,$runNumber)
                    $ErrorActionPreference='Stop'
                    $stopped=$false
                    if($lease){
                        $p=Get-Process -Id $lease.ProcessId -ErrorAction SilentlyContinue
                        if($p){
                            if($p.StartTime.ToUniversalTime().Ticks -ne $lease.StartTicks -or $p.Path -ne 'C:\Program Files\OpenVPN\bin\openvpn.exe'){throw 'Process ownership lost'}
                            $event=[Threading.EventWaitHandle]::OpenExisting($lease.Event)
                            try{[void]$event.Set()}finally{$event.Dispose()}
                            $stopped=$p.WaitForExit(10000)
                            if(-not $stopped){throw 'Graceful stop timed out; no force cleanup'}
                        }else{$stopped=$true}
                    }
                    # Exact task-owned names; refuse removal if filters have changed.
                    foreach($suffix in 'udp','icmp'){
                        $rule=Get-NetFirewallRule -Name "KvpOvpnNative20261106-$side-$suffix" -ErrorAction SilentlyContinue
                        if($rule){
                            $af=$rule | Get-NetFirewallAddressFilter
                            $pf=$rule | Get-NetFirewallPortFilter
                            $ap=$rule | Get-NetFirewallApplicationFilter
                            $intf=$rule | Get-NetFirewallInterfaceFilter
                            $wantLocal=if($suffix -eq 'udp'){if($side -eq 'server'){'198.18.20.1'}else{'198.18.20.4'}}else{if($side -eq 'server'){'10.253.125.1'}else{'10.253.125.2'}}
                            $wantPeer=if($suffix -eq 'udp'){if($side -eq 'server'){'198.18.20.4'}else{'198.18.20.1'}}else{if($side -eq 'server'){'10.253.125.2'}else{'10.253.125.1'}}
                            if(@($af.LocalAddress).Count -ne 1 -or $af.LocalAddress -ne $wantLocal -or @($af.RemoteAddress).Count -ne 1 -or $af.RemoteAddress -ne $wantPeer -or $rule.Action -ne 'Allow' -or $rule.Direction -ne 'Inbound'){throw 'Firewall ownership lost'}
                            if($suffix -eq 'udp'){
                                $alias=(Get-NetIPAddress -IPAddress $wantLocal).InterfaceAlias
                                if($pf.Protocol -ne 'UDP' -or $pf.LocalPort -ne '31285' -or $pf.RemotePort -ne '31285' -or $ap.Program -ne 'C:\Program Files\OpenVPN\bin\openvpn.exe' -or $intf.InterfaceAlias -ne $alias){throw 'UDP filter ownership lost'}
                            }else{
                                if($pf.Protocol -ne 'ICMPv4' -or $pf.IcmpType -notin @('8','8:*') -or $intf.InterfaceAlias -ne 'OpenVPN TAP-Windows6'){throw 'ICMP filter ownership lost'}
                            }
                            $rule | Remove-NetFirewallRule
                        }
                    }
                    $root=Join-Path $env:LOCALAPPDATA "KvpOpenVpnNative20261106-$runNumber"
                    $keysRemoved=$false
                    if(Test-Path -LiteralPath $root){
                        if((Get-Item -LiteralPath $root).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Task directory substituted'}
                        foreach($file in 'leaf.key','leaf.pem','lab.ovpn'){
                            $path=Join-Path $root $file
                            if(Test-Path -LiteralPath $path){Remove-Item -LiteralPath $path -Force}
                        }
                        $keysRemoved=-not (Test-Path (Join-Path $root 'leaf.key'))
                        # Keep empty directory as witness; no recursive delete.
                    }
                    [pscustomobject]@{Side=$side;ProcessStopped=$stopped;PrivateKeyRemoved=$keysRemoved
                        OpenVpnProcessCount=@(Get-Process -Name openvpn -ErrorAction SilentlyContinue).Count
                        RemainingTaskRules=@(Get-NetFirewallRule | Where-Object Name -like 'KvpOvpnNative20261106-*').Count
                        RemainingTunnelAddresses=@(Get-NetIPAddress | Where-Object IPAddress -like '10.253.125.*').Count}
                }
            } catch {
                [pscustomobject]@{Side=$side;CleanupFailed=$true;Category=[string]$_.CategoryInfo.Category;Type=$_.Exception.GetType().FullName;ErrorId=$_.FullyQualifiedErrorId}
            }
        })
        foreach($session in $sessions.Values){Remove-PSSession -Session $session}
    }
    $results.ProductAdmission=$false
    $results.Assessment='Incomplete'
    $clean=@($results.Teardown | Where-Object {$_.ProcessStopped -and $_.PrivateKeyRemoved -and $_.OpenVpnProcessCount -eq 0 -and $_.RemainingTaskRules -eq 0 -and $_.RemainingTunnelAddresses -eq 0}).Count -eq 2
    if(-not $results.Failure -and $clean){
        if($scenario -eq 'Positive' -and @($results.Native | Where-Object {$_.InitializationCompleted -and $_.Tls13ControlChannel -and $_.Aes256Gcm -and $_.TunSubnetConfigured -and $_.PingExit -eq 0 -and $_.PingReplies -eq 3}).Count -eq 2){
            $results.Assessment='NativeTunnelAndIcmpObserved'
        }
        if($scenario -eq 'WrongServerPin' -and @($results.Native | Where-Object {$_.Side -eq 'wpf' -and $_.PinVerificationFailed -and -not $_.InitializationCompleted -and $_.Addresses.Count -eq 0 -and $_.PingReplies -eq 0}).Count -eq 1){
            $results.Assessment='WrongServerPinRejected'
        }
    }
    [pscustomobject]$results
} | Select-Object * -ExcludeProperty PSComputerName,RunspaceId,PSShowComputerName
