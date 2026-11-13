# Arrêt ciblé de la recette synthétique Phase 10, dans la VM serveur seulement.
[CmdletBinding()]
param([Parameter(Mandatory)][ValidateSet('LAB_ONLY')][string]$LabOnly)
$ErrorActionPreference = 'Stop'
$cred = Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPP10Server.cred.xml')
$hostSession = New-PSSession -ComputerName 'KERMARIA-SRV-01' -ErrorAction Stop
try {
    Invoke-Command -Session $hostSession -ArgumentList $cred -ScriptBlock {
        param($credential)
        $id = [guid]'c31f4734-7a60-4851-8925-a4c70175a0e1'
        $vm = Get-VM -Id $id -ErrorAction Stop
        if ($vm.Name -cne 'KVP-P10-SERVER' -or $vm.State -ne 'Running') { throw 'VM serveur inattendue' }
        $switches = @(Get-VMNetworkAdapter -VMName $vm.Name | ForEach-Object SwitchName | Sort-Object)
        if (($switches -join ',') -cne 'vSwitch-KVP-P10-B,vSwitch-KVP-P10-NDIS-TEST') { throw 'Topologie inattendue' }
        $guest = New-PSSession -VMId $id -Credential $credential -ErrorAction Stop
        try {
            Invoke-Command -Session $guest -ScriptBlock {
                $ErrorActionPreference = 'Stop'
                $root = 'C:\LAB_ONLY\KermariaVPN-Phase10'
                $binaries = @(
                    @{Name='kvp-server-lab.exe';Hash='62366D0B3FDBE11FEF8E0EA847278F2173978A5F04553A469087749211E7AEB9'},
                    @{Name='kvp-crl-host-lab.exe';Hash='112243F135C361D9B9605920262FBD0E73515FC8BD7BDE32DC0068F1B95DF312'}
                )
                $before = @()
                foreach ($item in $binaries) {
                    $path = Join-Path $root $item.Name
                    if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -cne $item.Hash) { throw "Binaire différent : $path" }
                    $processes = @(Get-CimInstance Win32_Process -Filter ("Name='" + $item.Name + "'"))
                    foreach ($p in $processes) {
                        if ($p.ExecutablePath -cne $path) { throw "Processus homonyme inattendu : $($p.ProcessId)" }
                        $before += [pscustomobject]@{Name=$item.Name;Pid=$p.ProcessId;Path=$p.ExecutablePath}
                        Stop-Process -Id $p.ProcessId -ErrorAction Stop
                    }
                }
                Start-Sleep -Milliseconds 500
                $open = @(
                    Get-NetUDPEndpoint -LocalPort 4433 -ErrorAction SilentlyContinue |
                        Where-Object LocalAddress -in @('198.18.10.1','198.18.20.1')
                    Get-NetTCPConnection -LocalPort 18080 -State Listen -ErrorAction SilentlyContinue |
                        Where-Object LocalAddress -in @('198.18.10.1','198.18.20.1')
                )
                if ($open.Count -gt 0) { throw 'Sockets du laboratoire encore ouverts' }
                $names = @(
                    'KVP-P10-A-CRL-p10-synth-20261102-a1',
                    'KVP-P10-B-CRL-p10-synth-20261102-a1',
                    'KVP-P10-A-QUIC-p10-synth-20261102-a1',
                    'KVP-P10-B-QUIC-p10-synth-20261102-a1'
                )
                $rules = @(Get-NetFirewallRule -ErrorAction Stop | Where-Object DisplayName -in $names)
                foreach ($rule in $rules) { Remove-NetFirewallRule -Name $rule.Name -ErrorAction Stop }
                $remaining = @(Get-NetFirewallRule -ErrorAction Stop | Where-Object DisplayName -in $names)
                if ($remaining.Count -ne 0) { throw 'Règles de recette résiduelles' }
                [pscustomobject]@{Guest=$env:COMPUTERNAME;Stopped=$before;SocketsClosed=$true;RulesRemoved=@($rules | Select-Object -ExpandProperty DisplayName)}
            }
        } finally { Remove-PSSession $guest }
    }
} finally { Remove-PSSession $hostSession }
