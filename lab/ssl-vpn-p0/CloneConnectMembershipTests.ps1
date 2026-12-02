$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'CloneConnectMembership.ps1')
function MustRefuse([scriptblock]$action){try{& $action}catch{return};throw 'La garde devait refuser la fixture.'}
function Member([string]$id,[string]$name,[string]$switch){[pscustomobject]@{VMId=$id;VMName=$name;ResolvedVMId=$id;ResolvedVMName=$name;SwitchId=$switch}}
$transport='36845542-86df-429a-bedf-792474872bfa';$lan='03978b61-ee8f-4785-9566-8b31a4205fbe'
$client='6ea7a841-899e-4635-be76-39f0795ee371';$server='fde67366-90b7-412e-a5ed-c056b5071df2';$peer='af6eee36-b2de-4ea6-a02c-b0b7497f7280';$clone='371a79f4-724c-47d5-ba99-501df8ea3db9'
$ts=[pscustomobject]@{Name='KVP-SSL-P0-TRANSPORT';Id=$transport;SwitchType='Private'}
$ls=[pscustomobject]@{Name='KVP-SSL-P0-LAN';Id=$lan;SwitchType='Private'}
$tm=@((Member $client 'KVP-SSL-P0-CLIENT' $transport),(Member $server 'KVP-SSL-P0-SERVER' $transport),(Member $clone 'KVP-SSL-P0-CLIENT-CLONE' $transport))
$lm=@((Member $server 'KVP-SSL-P0-SERVER' $lan),(Member $peer 'KVP-SSL-P0-PEER' $lan))
Assert-CloneConnectSwitch $ts $tm ([guid]$client);Assert-CloneConnectSwitch $ls $lm ([guid]$peer)
Assert-CloneConnectSwitch $ts @($tm|Where-Object VMId -ne $clone)
Assert-CloneConnectRole 'Client' ([guid]$client) 'KVP-SSL-P0-CLIENT' 'KVP-P0-CLIENT'
Assert-CloneConnectRole 'Server' ([guid]$server) 'KVP-SSL-P0-SERVER' 'KVP-P0-SERVER'
Assert-CloneConnectRole 'Peer' ([guid]$peer) 'KVP-SSL-P0-PEER' 'KVP-P0-PEER'
MustRefuse {Assert-CloneConnectRole 'Client' ([guid]$clone) 'KVP-SSL-P0-CLIENT' 'KVP-P0-CLIENT'}
MustRefuse {Assert-CloneConnectSwitch ([pscustomobject]@{Name=$ts.Name;Id=$transport;SwitchType='External'}) $tm}
MustRefuse {Assert-CloneConnectSwitch ([pscustomobject]@{Name=$ts.Name;Id=$lan;SwitchType='Private'}) $tm}
MustRefuse {Assert-CloneConnectSwitch ([pscustomobject]@{Name='kvp-ssl-p0-transport';Id=$transport;SwitchType='Private'}) $tm}
MustRefuse {Assert-CloneConnectSwitch $ts @($tm+(Member 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa' 'KVP-SSL-P0-CLIENT' $transport))}
MustRefuse {Assert-CloneConnectSwitch $ts @($tm+(Member $peer 'KVP-SSL-P0-PEER' $transport))}
MustRefuse {Assert-CloneConnectSwitch $ls @($lm+(Member $clone 'KVP-SSL-P0-CLIENT-CLONE' $lan))}
MustRefuse {Assert-CloneConnectSwitch $ts @($tm+$tm[0])}
MustRefuse {Assert-CloneConnectSwitch $ts @($tm|Where-Object VMId -ne $client) ([guid]$client)}
$spoof=Member $clone 'KVP-SSL-P0-CLIENT-CLONE' $transport;$spoof.ResolvedVMName='KVP-SSL-P0-CLIENT'
MustRefuse {Assert-CloneConnectSwitch $ts @($tm[0],$tm[1],$spoof)}
$names=@{$client='KVP-SSL-P0-CLIENT';$server='KVP-SSL-P0-SERVER';$clone='KVP-SSL-P0-CLIENT-CLONE'}
$inventory=@($tm|ForEach-Object {[pscustomobject]@{VMId=[guid]$_.VMId;VMName=$_.VMName;SwitchId=[guid]$_.SwitchId}})
$listing={ $inventory }.GetNewClosure()
$resolver={param($id) [pscustomobject]@{Id=$id;Name=$names[$id.ToString()]}}.GetNewClosure()
$resolved=@(Get-CloneConnectVerifiedMembers ([guid]$transport) $listing $resolver)
if($resolved.Count -ne 3){throw 'Résolution par GUID incomplète.'}
Assert-CloneConnectSwitch $ts $resolved
MustRefuse {Get-CloneConnectVerifiedMembers ([guid]$transport) $listing {param($id) @()} }
'PASS fixtures membres P0 : GUID, nom, switch privé, clone et refus homonymes ; aucune VM'
