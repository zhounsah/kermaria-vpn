# Lecture seule. Contrôle l'identité et l'isolation des trois VM du sprint 11.1.
[CmdletBinding()]
param([switch]$Guests, [switch]$UnderlayPing)
$ErrorActionPreference = 'Stop'
if ($UnderlayPing -and -not $Guests) { throw 'UnderlayPing exige Guests' }
$spec = @(
    @{ Role='QUAL'; Name='KVP-P10-NDIS-QUAL-01'; Id='40900de7-8bf6-434e-8575-e626c52ecd14'; Switch='b1d46dbf-e293-474a-a455-07abfa885d3d'; Credential='KVPNDISQual.cred.xml'; Source='198.18.10.3'; Target='198.18.10.1' },
    @{ Role='C2'; Name='KVP-P10D-C2-DISPOSABLE-20261104'; Id='69cc8775-23ae-4651-90e7-1804cf8ad68b'; Switch='f0e42b40-096d-4807-aa63-e3dc077f5a96'; Credential='KVPC2Disposable.cred.xml'; Source='198.18.20.3'; Target='198.18.20.1' },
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
$result = Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $spec,($Guests.IsPresent),($UnderlayPing.IsPresent) -ScriptBlock {
    param($items,$readGuests,$checkUnderlay)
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
            $guest = Invoke-Command -VMId $vm.Id -Credential $entry.CredentialObject -ArgumentList $entry.Source,$entry.Target,$checkUnderlay -ErrorAction Stop -ScriptBlock {
                param($source,$target,$pingUnderlay)
                $defaultRoutes = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue) +
                    @(Get-NetRoute -DestinationPrefix '::/0' -ErrorAction SilentlyContinue)
                $forwarding = @(Get-NetIPInterface | Where-Object Forwarding -eq 'Enabled')
                if ($defaultRoutes.Count -ne 0 -or $forwarding.Count -ne 0) { throw 'Guest isolation mismatch' }
                $pingReplies = $null
                $pingPass = $null
                $underlayNeighbor = @()
                if ($pingUnderlay -and $source) {
                    if (@(Get-NetIPAddress -AddressFamily IPv4 -IPAddress $source -ErrorAction SilentlyContinue).Count -ne 1) { throw 'Source IP mismatch' }
                    $output = & ping.exe -S $source -n 3 $target
                    $pingCode = $LASTEXITCODE
                    $pingReplies = @($output | Select-String -Pattern 'TTL=').Count
                    $pingPass = ($pingCode -eq 0 -and $pingReplies -eq 3)
                    $underlayNeighbor = @(Get-NetNeighbor -AddressFamily IPv4 -IPAddress $target -ErrorAction SilentlyContinue |
                        ForEach-Object { [pscustomobject]@{ InterfaceAlias=[string]$_.InterfaceAlias; IPAddress=[string]$_.IPAddress; LinkLayerAddress=[string]$_.LinkLayerAddress; State=[string]$_.State } })
                }
                [pscustomobject]@{
                    Computer = $env:COMPUTERNAME
                    DefaultRoutes = 0
                    ForwardingInterfaces = 0
                    UnderlayReplies = $pingReplies
                    UnderlayPass = $pingPass
                    UnderlayNeighbor = $underlayNeighbor
                    PrivateIPv4 = @(Get-NetIPAddress -AddressFamily IPv4 | Where-Object IPAddress -like '198.*' | Select-Object InterfaceAlias,IPAddress)
                    Service = @(Get-CimInstance Win32_Service -Filter "Name='KermariaVpnLabAgent'" | Select-Object Name,State,StartName)
                    Miniports = @(Get-NetAdapter -IncludeHidden | Where-Object InterfaceDescription -like 'Kermaria*' | Select-Object Name,Status,MacAddress)
                }
            }
        }
        [pscustomobject]@{ Role=$entry.Role; Name=$vm.Name; Id=[string]$vm.Id; State=[string]$vm.State; PrivateSwitch=$sw.Name; Guest=$guest }
    }
} -ErrorAction Stop
$allPassed = -not $UnderlayPing -or @($result | Where-Object { $_.Role -in @('QUAL','C2') -and $_.Guest.UnderlayPass -ne $true }).Count -eq 0
[pscustomobject]@{ Mode='LAB_ONLY'; Utc=[DateTime]::UtcNow.ToString('o'); GuestsChecked=[bool]$Guests; UnderlayPing=$UnderlayPing.IsPresent; UnderlayPass=$allPassed; VMs=@($result) } | ConvertTo-Json -Depth 7
