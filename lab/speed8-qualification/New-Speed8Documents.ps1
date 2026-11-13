[CmdletBinding()]
param([Parameter(Mandatory)][string]$OutputDirectory)
$ErrorActionPreference='Stop'
[IO.Directory]::CreateDirectory([IO.Path]::GetFullPath($OutputDirectory)) | Out-Null
$scope=[ordered]@{organization_id='org-lab';machine_id='KVP-SPEED8-CLI';enrollment_id='9f2c53e7-20cf-4845-8f8a-1e7a9fb5e837'}
$adapter='88111111-1111-4111-8111-111111111111'
$profile='88222222-2222-4222-8222-222222222222'
$access=[ordered]@{
    Id='speed8-l3';DisplayName='Kermaria Speed8 L3 LAB_ONLY';LocalMac='028800000002';PeerMac='028800000001'
    LocalIp='10.254.88.2';PeerIp='10.254.88.1';Port=801;Vlan=88;Revision=1;AdapterName='Kermaria Speed8 L3'
    TransportLocalIp='198.18.10.2';TransportRemoteIp='198.18.10.1';TransportRemotePort=4438
    ServerName='KVP-MCTRL-LAB.lab.home.bzh';Organization='org-lab';Hub='speed8-l3'
    RootSha256='FEB7EFCD197400543841FCAD35AECD4E115BC6EBCD2D0098531713A2ECA74319'
    ClientSha256='F2BBBD5B73E5D6CE53411AC313B0F373FD34187BC91B0D94B19CE5F76668DCD0'
    LabAuthorization='speed8-authorization.json'
}
$desired=[ordered]@{
    version=1;scope=$scope;revision=1
    adapters=@([ordered]@{id=$adapter;generation=1;name='Kermaria Speed8 L3';kind='l3'})
    profiles=@([ordered]@{id=$profile;name='Speed8 point a point LAB_ONLY';kind='l3';adapter_id=$adapter;access_profile_id='speed8-l3'
        network=[ordered]@{address_mode='assigned';addresses=@('10.254.88.2/30');routes=@();dns_servers=@()}
        allowed_traffic_modes=@('allowed_networks');default_traffic_mode='allowed_networks'})
    always_on_profile_id=$null
    permissions=[ordered]@{use_vpn=$true;select_traffic_mode=$false;manage_adapters=$false;manage_profiles_and_assignments=$false;manage_always_on=$false}
    override_policy=$null
}
$documents=@{'profiles.json'=[ordered]@{Mode='ACTIVE_CANDIDATE';Profiles=@($access)};'desired.json'=$desired}
foreach($name in $documents.Keys){
    [IO.File]::WriteAllText((Join-Path $OutputDirectory $name),($documents[$name]|ConvertTo-Json -Depth 12),[Text.UTF8Encoding]::new($false))
}
Get-ChildItem -LiteralPath $OutputDirectory -Filter '*.json' | Get-FileHash -Algorithm SHA256
