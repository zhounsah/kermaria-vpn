[CmdletBinding()]
param([Parameter(Mandatory)][string]$EvidenceDirectory)
$ErrorActionPreference = 'Stop'
$baseline = Get-Content -LiteralPath (Join-Path $EvidenceDirectory 'baseline-Peer.json') -Raw | ConvertFrom-Json
if ($baseline.checkpoint.vm -cne 'KVP-SSL-P0-PEER' -or
    $baseline.checkpoint.checkpoint -cne 'SSL-P0-WINDOWS-CLEAN') { throw 'Checkpoint du pair non attesté.' }
$result = & (Join-Path $PSScriptRoot 'Invoke-P0Guest.ps1') -Role Peer -EvidenceDirectory $EvidenceDirectory -ScriptBlock {
    $ErrorActionPreference = 'Stop'
    $ip = Get-NetIPAddress -IPAddress '198.51.100.2' -AddressFamily IPv4 -ErrorAction Stop
    if ($env:COMPUTERNAME -cne 'KVP-P0-PEER' -or $ip.PrefixLength -ne 24 -or
        @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue).Count) {
        throw 'Invite de trafic hors du reseau prive assigne.'
    }
    $features = Install-WindowsFeature -Name DHCP,DNS -IncludeManagementTools
    if (-not $features.Success -or $features.RestartNeeded.ToString() -ne 'No') { throw 'Rôles réseau non confirmés ou redémarrage nécessaire.' }
    Import-Module DhcpServer,DnsServer
    $scope = '198.51.100.0'
    $bind = Get-DhcpServerv4Binding
    if (@($bind | Where-Object { $_.BindingState -and $_.IPAddress -ne $ip.IPAddress }).Count) {
        throw 'Une autre liaison DHCP est active.'
    }
    Set-DhcpServerv4Binding -InterfaceAlias $ip.InterfaceAlias -BindingState $true
    $existing = Get-DhcpServerv4Scope
    if (@($existing | Where-Object ScopeId -ne $scope).Count) { throw 'Une autre étendue DHCP est présente.' }
    if (-not $existing) {
        Add-DhcpServerv4Scope -Name 'Kermaria P0 LAN' -StartRange '198.51.100.100' -EndRange '198.51.100.149' `
            -SubnetMask '255.255.255.0' -State Active
    }
    $config = Get-DhcpServerv4Scope -ScopeId $scope
    if ($config.StartRange.ToString() -ne '198.51.100.100' -or $config.EndRange.ToString() -ne '198.51.100.149') {
        throw 'Pool DHCP de recette différent.'
    }
    Set-DhcpServerv4OptionValue -ScopeId $scope -DnsDomain 'ssl-p0.test' -DnsServer $ip.IPAddress
    Set-DnsServerRecursion -Enable $false
    if (-not (Get-DnsServerZone -Name 'ssl-p0.test' -ErrorAction SilentlyContinue)) {
        Add-DnsServerPrimaryZone -Name 'ssl-p0.test' -ZoneFile 'ssl-p0.test.dns' -DynamicUpdate None
    }
    $record = Get-DnsServerResourceRecord -ZoneName 'ssl-p0.test' -Name 'peer' -RRType A -ErrorAction SilentlyContinue
    if ($record -and $record.RecordData.IPv4Address.ToString() -ne $ip.IPAddress) {
        throw 'Adresse DNS de recette différente.'
    }
    if (-not $record) {
        Add-DnsServerResourceRecordA -Name peer -ZoneName 'ssl-p0.test' -IPv4Address $ip.IPAddress
    }
    $answer = Resolve-DnsName -Name peer.ssl-p0.test -Type A -Server $ip.IPAddress -DnsOnly
    [pscustomobject]@{computer=$env:COMPUTERNAME; dhcpScope=$config.ScopeId.ToString(); dhcpState=$config.State.ToString()
        dhcpFirst=$config.StartRange.ToString(); dhcpLast=$config.EndRange.ToString(); dnsName='peer.ssl-p0.test'
        dnsAnswer=$answer.IPAddress; dhcpService=(Get-Service DHCPServer).Status.ToString()
        dnsService=(Get-Service DNS).Status.ToString(); installedFeatureCodes=@($features.FeatureResult | Select-Object Name,Success)}
}
$result | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $EvidenceDirectory 'traffic-peer.json') -Encoding utf8
$result | ConvertTo-Json -Depth 6
if ($result.dnsAnswer -ne '198.51.100.2' -or $result.dnsService -ne 'Running' -or $result.dhcpService -ne 'Running') {
    throw 'Services de recette réseau non confirmés.'
}
