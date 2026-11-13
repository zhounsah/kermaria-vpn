$ErrorActionPreference = 'Stop'
$credentials = @{
    QUAL = Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPNDISQual.cred.xml')
    C2 = Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPC2Disposable.cred.xml')
    Relay = Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPP10Server.cred.xml')
}
$result = Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $credentials -ScriptBlock {
    param($credentials)
    $ErrorActionPreference = 'Stop'
    $switchIds = @([guid]'b1d46dbf-e293-474a-a455-07abfa885d3d',[guid]'f0e42b40-096d-4807-aa63-e3dc077f5a96')
    $switches = @(foreach ($id in $switchIds) { Get-VMSwitch -Id $id | Select-Object Name,Id,@{N='SwitchType';E={$_.SwitchType.ToString()}} })
    if (@($switches | Where-Object SwitchType -ne 'Private').Count -ne 0) { throw 'Transport switch is not Private' }
    $ids = [ordered]@{ QUAL = [guid]'40900de7-8bf6-434e-8575-e626c52ecd14'; C2 = [guid]'69cc8775-23ae-4651-90e7-1804cf8ad68b'; Relay = [guid]'c31f4734-7a60-4851-8925-a4c70175a0e1' }
    $expectedNames = @{ QUAL = 'KVP-P10-NDIS-QUAL-01'; C2 = 'KVP-P10D-C2-DISPOSABLE-20261104'; Relay = 'KVP-P10-SERVER' }
    $vms = foreach ($key in $ids.Keys) {
        $vm = Get-VM -Id $ids[$key]
        if ($vm.Name -ne $expectedNames[$key] -or $vm.State -ne 'Running') { throw "VM identity/state mismatch: $key" }
        [pscustomobject]@{ Role = $key; Name = $vm.Name; Id = $vm.Id; State = $vm.State.ToString(); NICs = @(Get-VMNetworkAdapter -VM $vm | Select-Object Name,MacAddress,SwitchName,SwitchId) }
    }
    $members = @(foreach ($vm in Get-VM) { foreach ($nic in Get-VMNetworkAdapter -VM $vm) { if ($nic.SwitchId -in $switchIds) { [pscustomobject]@{ VM = $vm.Name; VMId = $vm.Id; NIC = $nic.Name; MAC = $nic.MacAddress; SwitchId = $nic.SwitchId } } } })
    $allowed = @('KVP-P10-NDIS-QUAL-01','KVP-P10D-C2-DISPOSABLE-20261104','KVP-P10-SERVER')
    $otherMembers = @($members | Where-Object { $_.VM -notin $allowed })
    $guests = foreach ($key in $ids.Keys) {
        $guest = Invoke-Command -VMId $ids[$key] -Credential $credentials[$key] -ScriptBlock {
            $ErrorActionPreference = 'Stop'
            $nat = try { @(Get-NetNat -ErrorAction Stop | Select-Object Name,InternalIPInterfaceAddressPrefix) } catch { $null }
            $natError = if ($null -eq $nat) { 'Get-NetNat unavailable or failed' } else { $null }
            [pscustomobject]@{
                Utc = [DateTime]::UtcNow.ToString('o'); Computer = $env:COMPUTERNAME
                Adapters = @(Get-NetAdapter | Select-Object Name,InterfaceDescription,MacAddress,Status,ifIndex)
                IPv4 = @(Get-NetIPAddress -AddressFamily IPv4 | Select-Object InterfaceAlias,InterfaceIndex,IPAddress,PrefixLength)
                IPv6 = @(Get-NetIPAddress -AddressFamily IPv6 | Select-Object InterfaceAlias,InterfaceIndex,IPAddress,PrefixLength)
                IPv4Routes = @(Get-NetRoute -AddressFamily IPv4 | Select-Object DestinationPrefix,NextHop,InterfaceIndex)
                IPv6Routes = @(Get-NetRoute -AddressFamily IPv6 | Select-Object DestinationPrefix,NextHop,InterfaceIndex)
                Forwarding = @(Get-NetIPInterface | Select-Object InterfaceAlias,AddressFamily,Forwarding)
                DNS = @(Get-DnsClientServerAddress | Select-Object InterfaceAlias,AddressFamily,ServerAddresses)
                Nat = $nat; NatError = $natError
            }
        }
        [pscustomobject]@{ Role = $key; Guest = $guest }
    }
    [pscustomobject]@{ Utc = [DateTime]::UtcNow.ToString('o'); Switches = $switches; VMs = @($vms); TransportMembers = $members; OtherTransportMembers = $otherMembers; Guests = @($guests) }
}
$result | ConvertTo-Json -Depth 11 | Set-Content -LiteralPath (Join-Path $PSScriptRoot 'isolation-readonly.json') -Encoding utf8
$result | Select-Object Utc,Switches,TransportMembers,@{N='GuestSummary';E={@($_.Guests | ForEach-Object { [pscustomobject]@{Role=$_.Role;Computer=$_.Guest.Computer;IPv4=$_.Guest.IPv4;DefaultIPv4=@($_.Guest.IPv4Routes|Where-Object DestinationPrefix -eq '0.0.0.0/0');DefaultIPv6=@($_.Guest.IPv6Routes|Where-Object DestinationPrefix -eq '::/0');ForwardingEnabled=@($_.Guest.Forwarding|Where-Object Forwarding -ne 'Disabled');NAT=$_.Guest.Nat;NATError=$_.Guest.NatError}})}} | ConvertTo-Json -Depth 8
