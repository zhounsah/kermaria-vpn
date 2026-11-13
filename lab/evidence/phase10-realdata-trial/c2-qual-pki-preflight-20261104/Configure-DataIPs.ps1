$ErrorActionPreference='Stop'
$roles=@(
    [pscustomobject]@{Role='QUAL';VmId=[guid]'40900de7-8bf6-434e-8575-e626c52ecd14';Guest='KVP-P10-NDISQ1';Cred='KVPNDISQual.cred.xml';IfIndex=18;Mac='C6-6D-DD-FE-5A-FB';IP='198.19.10.1';Peer='198.19.10.2';Rule='KVP-C2-ICMP-QUAL-1351'},
    [pscustomobject]@{Role='C2';VmId=[guid]'69cc8775-23ae-4651-90e7-1804cf8ad68b';Guest='KVP-P10D-C2';Cred='KVPC2Disposable.cred.xml';IfIndex=10;Mac='BA-E8-34-21-9C-57';IP='198.19.10.2';Peer='198.19.10.1';Rule='KVP-C2-ICMP-C2-1351'}
)
$results=foreach($role in $roles){
    $cred=Import-Clixml (Join-Path $env:LOCALAPPDATA "KermariaVPN\$($role.Cred)")
    Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $cred,$role -ScriptBlock {
        param($cred,$role)
        $vm=Get-VM -Id $role.VmId
        if($vm.State -ne 'Running'){throw 'VM not running'}
        Invoke-Command -VMId $vm.Id -Credential $cred -ArgumentList $role -ScriptBlock {
            param($role)
            $ErrorActionPreference='Stop'
            if($env:COMPUTERNAME -ne $role.Guest){throw 'Guest mismatch'}
            $svc=Get-CimInstance Win32_Service -Filter "Name='KermariaVpnLabAgent'"
            $nic=Get-NetAdapter -InterfaceIndex $role.IfIndex
            if($svc.State -ne 'Running' -or $nic.Status -ne 'Up' -or $nic.MacAddress -ne $role.Mac -or $nic.Name -ne 'Ethernet 2'){throw 'Active miniport mismatch'}
            if(Get-NetIPAddress -IPAddress $role.IP -ErrorAction SilentlyContinue){throw 'Data IP already present'}
            if(Get-NetFirewallRule -Name $role.Rule -ErrorAction SilentlyContinue){throw 'ICMP rule already present'}
            $existing=@(Get-NetIPAddress -InterfaceIndex $role.IfIndex -AddressFamily IPv4 | Select-Object IPAddress,PrefixLength)
            $routes=@(Get-NetRoute -AddressFamily IPv4 | Where-Object DestinationPrefix -eq '0.0.0.0/0')
            if($routes.Count){throw 'Unexpected default route'}
            New-NetIPAddress -InterfaceIndex $role.IfIndex -IPAddress $role.IP -PrefixLength 24 -ErrorAction Stop | Out-Null
            New-NetFirewallRule -Name $role.Rule -DisplayName $role.Rule -Direction Inbound -Action Allow -Protocol ICMPv4 -IcmpType 8 -LocalAddress $role.IP -RemoteAddress $role.Peer -InterfaceAlias 'Ethernet 2' -Profile Any | Out-Null
            $added=Get-NetIPAddress -InterfaceIndex $role.IfIndex -IPAddress $role.IP -AddressFamily IPv4
            $rule=Get-NetFirewallRule -Name $role.Rule
            [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');Role=$role.Role;Guest=$env:COMPUTERNAME;BeforeIPv4=$existing;AddedIP=($added|Select-Object InterfaceIndex,IPAddress,PrefixLength,AddressState);Rule=($rule|Select-Object Name,Enabled,Direction,Action);Miniport=($nic|Select-Object Name,ifIndex,MacAddress,Status);Routes=@(Get-NetRoute -AddressFamily IPv4 | Where-Object DestinationPrefix -in @('198.19.10.0/24','0.0.0.0/0') | Select-Object DestinationPrefix,InterfaceIndex,NextHop)}
        }
    }
}
$results|ConvertTo-Json -Depth 7|Set-Content -LiteralPath (Join-Path $PSScriptRoot 'data-ips-configured.json') -Encoding utf8
$results|ConvertTo-Json -Depth 7
