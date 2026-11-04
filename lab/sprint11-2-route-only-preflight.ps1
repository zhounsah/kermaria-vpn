# Lecture seule : candidat distinct de C2. Aucune autorisation de mutation implicite.
[CmdletBinding()]
param([Parameter(Mandatory)][ValidateSet('TEST','QUAL')][string]$Candidate)
$ErrorActionPreference = 'Stop'
$spec = if ($Candidate -eq 'QUAL') {
    [pscustomobject]@{
        Name='KVP-P10-NDIS-QUAL-01'; Id='40900de7-8bf6-434e-8575-e626c52ecd14'
        Switches=@('34a71977-6075-4bac-a93c-4946d1e8905c','b1d46dbf-e293-474a-a455-07abfa885d3d')
        Credential='KVPNDISQual.cred.xml'
    }
} else {
    [pscustomobject]@{
        Name='KVP-P10-NDIS-TEST-01'; Id='d581af1b-7270-4374-a5db-fe4f71283374'
        Switches=@('b1d46dbf-e293-474a-a455-07abfa885d3d')
        Credential='KVPLabTest.cred.xml'
    }
}
$credentialPath = Join-Path (Join-Path $env:LOCALAPPDATA 'KermariaVPN') $spec.Credential
$credential = Import-Clixml -LiteralPath $credentialPath
if ($credential -isnot [System.Management.Automation.PSCredential]) { throw 'Credential type invalid' }
$result = Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $credential,$spec -ErrorAction Stop -ScriptBlock {
    param($guestCredential,$expected)
    if ($env:COMPUTERNAME -cne 'KERMARIA-SRV-01') { throw 'Unexpected host' }
    $vm = Get-VM -Id ([guid]$expected.Id) -ErrorAction Stop
    $links = @(Get-VMNetworkAdapter -VM $vm)
    $switches = @($links | ForEach-Object {
        $sw = Get-VMSwitch -Id $_.SwitchId -ErrorAction Stop
        [pscustomobject]@{ Adapter=$_.Name; Id=[string]$sw.Id; Name=$sw.Name; Type=[string]$sw.SwitchType }
    })
    if ($vm.Name -cne $expected.Name -or $vm.State -ne 'Running' -or
        $switches.Count -ne $expected.Switches.Count -or
        @($switches | Where-Object { $_.Type -ne 'Private' -or $_.Id -notin $expected.Switches }).Count -ne 0 -or
        @($expected.Switches | Where-Object { $_ -notin $switches.Id }).Count -ne 0) {
        throw 'Candidate VM identity or isolation mismatch'
    }
    $snapshots = @(Get-VMSnapshot -VM $vm -ErrorAction Stop | Select-Object Name,Id,CreationTime)
    $guest = Invoke-Command -VMId $vm.Id -Credential $guestCredential -ErrorAction Stop -ScriptBlock {
        $defaultRoutes = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue) +
            @(Get-NetRoute -AddressFamily IPv6 -DestinationPrefix '::/0' -ErrorAction SilentlyContinue)
        $forwarding = @(Get-NetIPInterface | Where-Object Forwarding -eq 'Enabled')
        $routes = @(Get-NetRoute -AddressFamily IPv4 | ForEach-Object {
            [pscustomobject]@{
                DestinationPrefix=[string]$_.DestinationPrefix; NextHop=[string]$_.NextHop
                InterfaceIndex=[int]$_.InterfaceIndex; InterfaceAlias=[string]$_.InterfaceAlias
                RouteMetric=[int]$_.RouteMetric; Protocol=[string]$_.Protocol; PolicyStore=[string]$_.PolicyStore
            }
        } | Sort-Object DestinationPrefix,InterfaceIndex,NextHop,RouteMetric)
        $miniports = @(Get-NetAdapter -IncludeHidden | Where-Object InterfaceDescription -like 'Kermaria*' |
            Select-Object Name,Status,InterfaceDescription,InterfaceGuid,InterfaceIndex,MacAddress,PnPDeviceID)
        $drivers = @(Get-CimInstance Win32_SystemDriver | Where-Object Name -like 'Kermaria*' |
            Select-Object Name,State,PathName)
        $hashes = @($drivers | ForEach-Object {
            $raw = [string]$_.PathName
            $path = if ($raw -match '^\\SystemRoot\\(.+)$') { Join-Path $env:SystemRoot $Matches[1] }
                elseif ($raw -match '^[A-Za-z]:\\') { $raw } else { $null }
            if ($path -and (Test-Path -LiteralPath $path -PathType Leaf)) {
                [pscustomobject]@{ Name=$_.Name; Sha256=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash }
            }
        })
        [pscustomobject]@{
            Computer=$env:COMPUTERNAME
            Utc=[DateTime]::UtcNow.ToString('o')
            DefaultRouteCount=$defaultRoutes.Count
            ForwardingCount=$forwarding.Count
            PrivateAddresses=@(Get-NetIPAddress -AddressFamily IPv4 | Where-Object IPAddress -like '198.*' |
                Select-Object IPAddress,PrefixLength,InterfaceIndex,InterfaceAlias)
            Routes=$routes
            Miniports=$miniports
            Drivers=$drivers
            DriverHashes=$hashes
            Service=@(Get-CimInstance Win32_Service -Filter "Name='KermariaVpnLabAgent'" |
                Select-Object Name,State,StartName,PathName)
        }
    }
    [pscustomobject]@{
        Mode='LAB_ONLY_READ_ONLY'
        Host=$env:COMPUTERNAME
        VmName=$vm.Name
        VmId=[string]$vm.Id
        Switches=$switches
        Snapshots=$snapshots
        Guest=$guest
    }
}
$result | ConvertTo-Json -Depth 8
