# Lecture seule. Contrôle l'identité et l'isolation des trois VM du sprint 11.1.
[CmdletBinding()]
param([switch]$Guests)
$ErrorActionPreference = 'Stop'
$spec = @(
    @{ Role='QUAL'; Name='KVP-P10-NDIS-QUAL-01'; Id='40900de7-8bf6-434e-8575-e626c52ecd14'; Switch='b1d46dbf-e293-474a-a455-07abfa885d3d'; Credential='KVPNDISQual.cred.xml' },
    @{ Role='C2'; Name='KVP-P10D-C2-DISPOSABLE-20261104'; Id='69cc8775-23ae-4651-90e7-1804cf8ad68b'; Switch='f0e42b40-096d-4807-aa63-e3dc077f5a96'; Credential='KVPC2Disposable.cred.xml' },
    @{ Role='Relay'; Name='KVP-P10-SERVER'; Id='c31f4734-7a60-4851-8925-a4c70175a0e1'; Switch='f0e42b40-096d-4807-aa63-e3dc077f5a96'; Credential='KVPP10Server.cred.xml' }
)
if ($Guests) {
    foreach ($entry in $spec) {
        $path = Join-Path (Join-Path $env:LOCALAPPDATA 'KermariaVPN') $entry.Credential
        if (-not (Test-Path -LiteralPath $path)) { throw "Missing local credential for $($entry.Role)" }
        $entry.CredentialObject = Import-Clixml -LiteralPath $path
        if ($entry.CredentialObject -isnot [System.Management.Automation.PSCredential]) { throw 'Invalid local credential type' }
    }
}
$result = Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $spec,($Guests.IsPresent) -ScriptBlock {
    param($items,$readGuests)
    if ($env:COMPUTERNAME -ne 'KERMARIA-SRV-01') { throw 'Unexpected host' }
    foreach ($entry in $items) {
        $vm = Get-VM -Id ([guid]$entry.Id) -ErrorAction Stop
        if ($vm.Name -cne $entry.Name -or $vm.State -ne 'Running') { throw "VM mismatch: $($entry.Role)" }
        $sw = Get-VMSwitch -Id ([guid]$entry.Switch) -ErrorAction Stop
        if ($sw.SwitchType -ne 'Private' -or @(Get-VMNetworkAdapter -VM $vm | Where-Object SwitchId -eq $sw.Id).Count -ne 1) {
            throw "Private switch mismatch: $($entry.Role)"
        }
        $guest = $null
        if ($readGuests) {
            $guest = Invoke-Command -VMId $vm.Id -Credential $entry.CredentialObject -ErrorAction Stop -ScriptBlock {
                $defaultRoutes = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue) +
                    @(Get-NetRoute -DestinationPrefix '::/0' -ErrorAction SilentlyContinue)
                $forwarding = @(Get-NetIPInterface | Where-Object Forwarding -eq 'Enabled')
                if ($defaultRoutes.Count -ne 0 -or $forwarding.Count -ne 0) { throw 'Guest isolation mismatch' }
                [pscustomobject]@{
                    Computer = $env:COMPUTERNAME
                    DefaultRoutes = 0
                    ForwardingInterfaces = 0
                    Service = @(Get-CimInstance Win32_Service -Filter "Name='KermariaVpnLabAgent'" | Select-Object Name,State,StartName)
                    Miniports = @(Get-NetAdapter -IncludeHidden | Where-Object InterfaceDescription -like 'Kermaria*' | Select-Object Name,Status,MacAddress)
                }
            }
        }
        [pscustomobject]@{ Role=$entry.Role; Name=$vm.Name; Id=[string]$vm.Id; State=[string]$vm.State; PrivateSwitch=$sw.Name; Guest=$guest }
    }
} -ErrorAction Stop
[pscustomobject]@{ Mode='LAB_ONLY'; Utc=[DateTime]::UtcNow.ToString('o'); GuestsChecked=[bool]$Guests; VMs=@($result) } | ConvertTo-Json -Depth 7
