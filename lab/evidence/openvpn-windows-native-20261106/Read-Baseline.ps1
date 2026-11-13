param([Parameter(Mandatory)][pscredential]$GuestCredential,
      [Parameter(Mandatory)][ValidateSet('KVP-P10-WPF-NATIVE-20261105','KVP-P10-SERVER')][string]$VmName)
$ErrorActionPreference='Stop'
Invoke-Command -ComputerName KERMARIA-SRV-01.home.bzh -ArgumentList $VmName,$GuestCredential -ScriptBlock {
    param($name,$credential)
    $ErrorActionPreference='Stop'
    $expected=@{'KVP-P10-WPF-NATIVE-20261105'='f3449f28-bf6d-44e1-9041-d376dcfae087';'KVP-P10-SERVER'='c31f4734-7a60-4851-8925-a4c70175a0e1'}
    $vm=Get-VM -Name $name
    if($vm.Id.ToString() -ne $expected[$name] -or $vm.State -ne 'Running'){throw 'VM identity/state mismatch'}
    $nics=@(Get-VMNetworkAdapter -VM $vm)
    foreach($nic in $nics){if((Get-VMSwitch -Id $nic.SwitchId).SwitchType -ne 'Private'){throw 'Non-private switch'}}
    $g=Invoke-Command -VMId $vm.Id -Credential $credential -ScriptBlock {
        $ErrorActionPreference='Stop'
        $exe='C:\Program Files\OpenVPN\bin\openvpn.exe'
        $sig=Get-AuthenticodeSignature -LiteralPath $exe
        $os=Get-CimInstance Win32_OperatingSystem
        [pscustomobject]@{
            Computer=$env:COMPUTERNAME;OS=$os.Caption;Build=$os.BuildNumber;SecureBoot=Confirm-SecureBootUEFI
            ExeSha256=(Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash;Signature=[string]$sig.Status;Signer=$sig.SignerCertificate.Subject
            Routes=@(Get-NetRoute | Sort-Object InterfaceIndex,DestinationPrefix | Select-Object DestinationPrefix,InterfaceIndex,NextHop,RouteMetric)
            Addresses=@(Get-NetIPAddress | Sort-Object InterfaceIndex,IPAddress | Select-Object InterfaceIndex,IPAddress,PrefixLength,PrefixOrigin,SuffixOrigin,AddressState)
            IpInterfaces=@(Get-NetIPInterface | Sort-Object InterfaceIndex,AddressFamily | Select-Object InterfaceIndex,AddressFamily,Dhcp,Forwarding,ConnectionState,InterfaceMetric)
            Adapters=@(Get-NetAdapter | Sort-Object ifIndex | Select-Object Name,InterfaceDescription,InterfaceGuid,Status,MacAddress,ifIndex)
            Services=@(Get-Service | Where-Object Name -match 'OpenVPN|tap0901|Kermaria|RemoteAccess|IKEEXT' | ForEach-Object {[pscustomobject]@{Name=$_.Name;Status=[string]$_.Status;StartType=[string]$_.StartType}})
            Processes=@(Get-Process | Select-Object Name,Id,StartTime)
            OpenVpnProcesses=@(Get-Process -Name openvpn -ErrorAction SilentlyContinue | Select-Object Id,StartTime)
            Udp=@(Get-NetUDPEndpoint | Select-Object LocalAddress,LocalPort,OwningProcess)
            FirewallProfiles=@(Get-NetFirewallProfile | Select-Object Name,Enabled,DefaultInboundAction,DefaultOutboundAction)
            FirewallRules=@(Get-NetFirewallRule -PolicyStore ActiveStore | Sort-Object Name | Select-Object Name,Enabled,Direction,Action,Profile,PolicyStoreSourceType)
            StandardProfiles=@(Get-ChildItem 'C:\Program Files\OpenVPN\config','C:\Program Files\OpenVPN\config-auto' -Filter '*.ovpn' | Select-Object -ExpandProperty Name)
            ExecutionPolicy=[string](Get-ExecutionPolicy)
            StoreThumbprints=@(Get-ChildItem Cert:\LocalMachine\My,Cert:\LocalMachine\Root,Cert:\LocalMachine\TrustedPublisher,Cert:\CurrentUser\My | Select-Object -ExpandProperty Thumbprint | Sort-Object)
        }
    }
    [pscustomobject]@{
        ObservedAtUtc=[datetime]::UtcNow.ToString('o');VmName=$name;VmId=[string]$vm.Id;Generation=$vm.Generation
        SecureBoot=[string](Get-VMFirmware -VM $vm).SecureBoot
        Topology=@($nics | ForEach-Object {$s=Get-VMSwitch -Id $_.SwitchId;[pscustomobject]@{SwitchId=[string]$s.Id;Type=[string]$s.SwitchType;MacAddress=$_.MacAddress}})
        Checkpoints=@(Get-VMSnapshot -VM $vm | Select-Object Name,Id,CreationTime)
        Guest=$g | Select-Object * -ExcludeProperty PSComputerName,RunspaceId,PSShowComputerName
    }
} | Select-Object * -ExcludeProperty PSComputerName,RunspaceId,PSShowComputerName
