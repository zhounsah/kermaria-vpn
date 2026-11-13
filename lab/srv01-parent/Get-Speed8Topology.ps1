$ErrorActionPreference='Stop'
$uuid=[guid](Get-CimInstance Win32_ComputerSystemProduct).UUID
if($env:COMPUTERNAME -ne 'KERMARIA-SRV-01' -or $uuid -ne [guid]'4C4C4544-004C-4E10-8053-B7C04F563333'){throw 'Hote inattendu'}
$machines=@()
foreach($pair in @(@('d65dce9c-1f70-4285-b57d-f2cbeb847b72','KVP-SPEED8-CLIENT-20261110'),@('f4a2b1ce-d6e3-46c1-9318-7079afdd1765','KVP-SPEED8-SERVER-20261110'))){
    $v=Get-VM -Id $pair[0]
    if($v.Name -cne $pair[1] -or $v.ProcessorCount -ne 8 -or $v.MemoryStartup -ne 4GB -or $v.DynamicMemoryEnabled){throw 'Ressources VM inattendues'}
    $adapters=@(Get-VMNetworkAdapter -VM $v)
    if($adapters.Count -ne 1){throw 'Carte supplementaire'}
    $switch=Get-VMSwitch -Id $adapters[0].SwitchId
    if($switch.SwitchType -ne 'Private' -or $switch.Name -cne 'KVP-SPEED8'){throw 'Isolation inattendue'}
    $machines+=[ordered]@{name=$v.Name;id=$v.Id.ToString();state=$v.State.ToString();logicalProcessors=$v.ProcessorCount;memoryStartupBytes=$v.MemoryStartup;dynamicMemory=$v.DynamicMemoryEnabled;mac=$adapters[0].MacAddress;switchId=$switch.Id.ToString();switchType=$switch.SwitchType.ToString()}
}
$network=[ordered]@{
    addresses=@(Get-NetIPAddress|Sort-Object InterfaceIndex,IPAddress|Select-Object InterfaceIndex,AddressFamily,IPAddress,PrefixLength,PrefixOrigin,SuffixOrigin)
    routes=@(Get-NetRoute|Sort-Object InterfaceIndex,DestinationPrefix,NextHop|Select-Object InterfaceIndex,AddressFamily,DestinationPrefix,NextHop,RouteMetric,Protocol)
}
$bytes=[Text.Encoding]::UTF8.GetBytes(($network|ConvertTo-Json -Depth 5 -Compress))
$sha=[Security.Cryptography.SHA256]::Create()
try{$digest=([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-','')}finally{$sha.Dispose()}
[ordered]@{host=$env:COMPUTERNAME;hostSmbiosUuid=$uuid.ToString();timestampUtc=[DateTime]::UtcNow.ToString('O');machines=$machines;hostL3Sha256=$digest;hostAddressCount=$network.addresses.Count;hostRouteCount=$network.routes.Count}|ConvertTo-Json -Depth 6
