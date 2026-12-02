# Load-only LAB guard. Members must have been resolved by VMId, not VMName.
$script:P0PrivateSwitches=@{
    'KVP-SSL-P0-TRANSPORT'=@{Id='36845542-86df-429a-bedf-792474872bfa';Members=@{
        '6ea7a841-899e-4635-be76-39f0795ee371'='KVP-SSL-P0-CLIENT';
        'fde67366-90b7-412e-a5ed-c056b5071df2'='KVP-SSL-P0-SERVER';
        '371a79f4-724c-47d5-ba99-501df8ea3db9'='KVP-SSL-P0-CLIENT-CLONE'}}
    'KVP-SSL-P0-LAN'=@{Id='03978b61-ee8f-4785-9566-8b31a4205fbe';Members=@{
        'fde67366-90b7-412e-a5ed-c056b5071df2'='KVP-SSL-P0-SERVER';
        'af6eee36-b2de-4ea6-a02c-b0b7497f7280'='KVP-SSL-P0-PEER'}}
}
function Assert-CloneConnectRole([string]$Role,[guid]$Id,[string]$Name,[string]$Computer) {
    $rules=@{
        Client=@('6ea7a841-899e-4635-be76-39f0795ee371','KVP-SSL-P0-CLIENT','KVP-P0-CLIENT');
        Server=@('fde67366-90b7-412e-a5ed-c056b5071df2','KVP-SSL-P0-SERVER','KVP-P0-SERVER');
        Peer=@('af6eee36-b2de-4ea6-a02c-b0b7497f7280','KVP-SSL-P0-PEER','KVP-P0-PEER')
    }
    if(-not $rules.ContainsKey($Role) -or $Id -ne [guid]$rules[$Role][0] -or
       $Name -cne $rules[$Role][1] -or $Computer -cne $rules[$Role][2]){throw 'GUID, nom ou rôle historique différent.'}
}
function Get-CloneConnectVerifiedMembers([guid]$SwitchId,[scriptblock]$ListAdapters,[scriptblock]$ResolveVm) {
    foreach($member in @(& $ListAdapters|Where-Object {$_.SwitchId -eq $SwitchId})){
        if($null -eq $member.VMId -or [guid]$member.VMId -eq [guid]::Empty){throw 'Membre de switch sans GUID.'}
        $resolved=@(& $ResolveVm ([guid]$member.VMId))
        if($resolved.Count -ne 1 -or $null -eq $resolved[0]){throw 'Résolution VM absente ou ambiguë.'}
        [pscustomobject]@{SwitchId=$member.SwitchId.ToString();VMId=$member.VMId.ToString();VMName=$member.VMName;
            ResolvedVMId=$resolved[0].Id.ToString();ResolvedVMName=$resolved[0].Name}
    }
}
function Assert-CloneConnectSwitch($Switch,[object[]]$Members,[guid]$RequiredVmId=[guid]::Empty) {
    if($null -eq $Switch -or [string]$Switch.Name -cnotin @('KVP-SSL-P0-TRANSPORT','KVP-SSL-P0-LAN') -or
       -not $script:P0PrivateSwitches.ContainsKey([string]$Switch.Name)){throw 'Commutateur P0 inconnu.'}
    $rule=$script:P0PrivateSwitches[[string]$Switch.Name]
    if([string]$Switch.Id -cne $rule.Id -or [string]$Switch.SwitchType -cne 'Private'){throw 'Identité ou type du switch P0 différent.'}
    $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach($member in $Members){
        if($null -eq $member -or [string]$member.SwitchId -cne $rule.Id -or
           -not $rule.Members.ContainsKey([string]$member.VMId) -or
           [string]$member.VMName -cne $rule.Members[[string]$member.VMId] -or
           [string]$member.ResolvedVMId -cne [string]$member.VMId -or
           [string]$member.ResolvedVMName -cne [string]$member.VMName -or
           -not $seen.Add([string]$member.VMId)){throw 'Membre P0 inconnu, homonyme ou ambigu.'}
    }
    if($RequiredVmId -ne [guid]::Empty -and -not $seen.Contains($RequiredVmId.ToString())){
        throw "VM cible absente de l’inventaire du switch."
    }
}
