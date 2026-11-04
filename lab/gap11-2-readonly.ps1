# Diagnostic en lecture seule des VM privees identifiees ; aucune cle ni ligne de commande.
$ErrorActionPreference = 'Stop'
$spec = @(
    @{ Role='QUAL'; Name='KVP-P10-NDIS-QUAL-01'; Id='40900de7-8bf6-434e-8575-e626c52ecd14'; Switch='b1d46dbf-e293-474a-a455-07abfa885d3d'; Credential='KVPNDISQual.cred.xml'; Target='198.18.10.1' },
    @{ Role='C2'; Name='KVP-P10D-C2-DISPOSABLE-20261104'; Id='69cc8775-23ae-4651-90e7-1804cf8ad68b'; Switch='f0e42b40-096d-4807-aa63-e3dc077f5a96'; Credential='KVPC2Disposable.cred.xml'; Target='198.18.20.1' },
    @{ Role='Relay'; Name='KVP-P10-SERVER'; Id='c31f4734-7a60-4851-8925-a4c70175a0e1'; Switch='f0e42b40-096d-4807-aa63-e3dc077f5a96'; Credential='KVPP10Server.cred.xml'; Target='' }
)
foreach ($entry in $spec) {
    $entry.CredentialObject = Import-Clixml -LiteralPath (Join-Path (Join-Path $env:LOCALAPPDATA 'KermariaVPN') $entry.Credential)
    if ($entry.CredentialObject -isnot [System.Management.Automation.PSCredential]) { throw 'Credential type invalid' }
}
$result = Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList (,$spec) -ErrorAction Stop -ScriptBlock {
    param($items)
    if ($env:COMPUTERNAME -ne 'KERMARIA-SRV-01') { throw 'Unexpected host' }
    foreach ($entry in $items) {
        $vm = Get-VM -Id ([guid]$entry.Id) -ErrorAction Stop
        $sw = Get-VMSwitch -Id ([guid]$entry.Switch) -ErrorAction Stop
        if ($vm.Name -cne $entry.Name -or $vm.State -ne 'Running' -or $sw.SwitchType -ne 'Private' -or @(Get-VMNetworkAdapter -VM $vm | Where-Object SwitchId -eq $sw.Id).Count -ne 1) { throw "Isolation mismatch: $($entry.Role)" }
        $guest = Invoke-Command -VMId $vm.Id -Credential $entry.CredentialObject -ArgumentList $entry.Role,$entry.Target -ErrorAction Stop -ScriptBlock {
            param($role,$target)
            $routes = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue) + @(Get-NetRoute -DestinationPrefix '::/0' -ErrorAction SilentlyContinue)
            $forwarding = @(Get-NetIPInterface | Where-Object Forwarding -eq 'Enabled')
            if ($routes.Count -ne 0 -or $forwarding.Count -ne 0) { throw 'Guest isolation mismatch' }
            $tcp = $null
            if ($target) {
                $client = [System.Net.Sockets.TcpClient]::new()
                try { $pending = $client.BeginConnect($target,18080,$null,$null); $tcp = if ($pending.AsyncWaitHandle.WaitOne(2500)) { try { $client.EndConnect($pending); 'connected' } catch { 'refused_or_unreachable' } } else { 'timeout' } } finally { $client.Dispose() }
            }
            $udpListeners = @(Get-NetUDPEndpoint -LocalPort 4433 -ErrorAction SilentlyContinue | Select-Object LocalAddress,LocalPort,OwningProcess)
            $tcpListeners = @(Get-NetTCPConnection -LocalPort 18080 -State Listen -ErrorAction SilentlyContinue | Select-Object LocalAddress,LocalPort,OwningProcess)
            $processes = @($udpListeners + $tcpListeners | ForEach-Object OwningProcess | Sort-Object -Unique | ForEach-Object { Get-Process -Id $_ -ErrorAction SilentlyContinue | Select-Object Id,ProcessName })
            $rules = @()
            if ($role -eq 'Relay') {
                $rules = @(Get-NetFirewallRule -Enabled True -Direction Inbound -PolicyStore ActiveStore | ForEach-Object {
                    $rule = $_
                    Get-NetFirewallPortFilter -AssociatedNetFirewallRule $rule | Where-Object { $_.Protocol -in @('TCP','UDP','6','17') -and ($_.LocalPort -eq 'Any' -or $_.LocalPort -match '(^|,)(4433|18080)(,|$)') } | ForEach-Object {
                        [pscustomobject]@{ Name=$rule.Name; Action=[string]$rule.Action; Profile=[string]$rule.Profile; Protocol=[string]$_.Protocol; LocalPort=[string]$_.LocalPort }
                    }
                })
            }
            $certs = @(Get-ChildItem Cert:\LocalMachine\My,Cert:\LocalMachine\Root | Where-Object { $_.Subject -match 'lab-org|Kermaria.*LAB|KVP.*LAB' } | ForEach-Object { [pscustomobject]@{ Subject=$_.Subject; NotBeforeUtc=$_.NotBefore.ToUniversalTime().ToString('o'); NotAfterUtc=$_.NotAfter.ToUniversalTime().ToString('o'); HasPrivateKey=$_.HasPrivateKey } })
            [pscustomobject]@{ Utc=[DateTime]::UtcNow.ToString('o'); Computer=$env:COMPUTERNAME; DefaultRouteCount=$routes.Count; ForwardingCount=$forwarding.Count; Neighbor=@(if($target){Get-NetNeighbor -AddressFamily IPv4 -IPAddress $target -ErrorAction SilentlyContinue | Select-Object InterfaceAlias,IPAddress,State}); Tcp18080=$tcp; Udp4433=$udpListeners; Tcp18080Listeners=$tcpListeners; ListenerProcesses=$processes; CandidateFirewallRules=$rules; LabCertificateMetadata=$certs; Service=@(Get-CimInstance Win32_Service -Filter "Name='KermariaVpnLabAgent'" | Select-Object Name,State,StartName); Miniports=@(Get-NetAdapter -IncludeHidden | Where-Object InterfaceDescription -like 'Kermaria*' | Select-Object Name,Status) }
        }
        [pscustomobject]@{ Role=$entry.Role; Name=$vm.Name; Id=[string]$vm.Id; State=[string]$vm.State; PrivateSwitch=$sw.Name; Guest=$guest }
    }
}
[pscustomobject]@{ Mode='LAB_ONLY'; Utc=[DateTime]::UtcNow.ToString('o'); VMs=@($result) } | ConvertTo-Json -Depth 8
