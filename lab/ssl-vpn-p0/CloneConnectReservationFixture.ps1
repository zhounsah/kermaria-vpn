# Fixture-only building blocks. They do not connect to a VM or reserve P0.
. (Join-Path $PSScriptRoot 'CloneConnectMembership.ps1')
function Assert-CloneConnectFixtureSnapshot($Snapshot) {
    $source='6ea7a841-899e-4635-be76-39f0795ee371';$server='fde67366-90b7-412e-a5ed-c056b5071df2'
    $clone='371a79f4-724c-47d5-ba99-501df8ea3db9';$switchId='36845542-86df-429a-bedf-792474872bfa'
    [guid]$interfaceId=[guid]::Empty
    if($null -eq $Snapshot -or $Snapshot.scope -cne 'FIXTURE_ONLY' -or $Snapshot.identityAttested -ne $true -or
       $Snapshot.clone.vmId -cne $clone -or $Snapshot.clone.vmName -cne 'KVP-SSL-P0-CLIENT-CLONE' -or
       $Snapshot.clone.computer -cne 'KVP-P0-CLONE1' -or $Snapshot.clone.domain -ne $false -or
       $Snapshot.clone.admin -ne $true -or $Snapshot.clone.secureBoot -ne $true -or $Snapshot.clone.tpmReady -ne $true -or
       $Snapshot.clone.machineSidSha256 -cnotmatch '^[A-F0-9]{64}$' -or
       $Snapshot.clone.machineSidSha256 -ceq $Snapshot.sourceSidSha256 -or
       $Snapshot.sourceSidSha256 -cne '25B00B6AA814F4BD9A8470EF7F37F526A8A9A739AF053337861129E082E7C7E3' -or
       $Snapshot.clone.readMethod -cne 'PowerShellDirect' -or $Snapshot.clone.connectedSwitch -cne '' -or
       $Snapshot.clone.configComplete -ne $true -or $null -eq $Snapshot.clone.addresses -or
       $null -eq $Snapshot.clone.ipv6 -or $null -eq $Snapshot.clone.dns -or $null -eq $Snapshot.clone.gateways -or
       $Snapshot.clone.dhcpEnabled -ne $false -or $Snapshot.clone.mac -cne $Snapshot.clone.hostMac -or
       -not [guid]::TryParse([string]$Snapshot.clone.interfaceGuid,[ref]$interfaceId) -or $interfaceId -eq [guid]::Empty){
        throw 'Identité ou état initial de fixture incomplet.'
    }
    if(@($Snapshot.clone.dns).Count -ne 0 -or @($Snapshot.clone.gateways).Count -ne 0){throw 'Configuration clone préexistante incompatible.'}
    foreach($address in @($Snapshot.clone.addresses)){
        $ip=$null
        if($null -eq $address -or -not [Net.IPAddress]::TryParse([string]$address.address,[ref]$ip) -or
           $ip.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or $address.prefix -ne 16 -or
           $address.origin -cne 'WellKnown' -or $ip.GetAddressBytes()[0] -ne 169 -or $ip.GetAddressBytes()[1] -ne 254){
            throw 'Adresse clone préexistante non attribuable.'
        }
    }
    foreach($address in @($Snapshot.clone.ipv6)){$ip=$null;if(-not [Net.IPAddress]::TryParse([string]$address,[ref]$ip) -or
        $ip.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetworkV6){throw 'Adresse IPv6 clone non lisible.'}}
    $switch=[pscustomobject]@{Name='KVP-SSL-P0-TRANSPORT';Id=$switchId;SwitchType=$Snapshot.switchType}
    if($Snapshot.switchId -cne $switchId -or @($Snapshot.members).Count -ne 2){throw 'Inventaire du switch de fixture incomplet.'}
    Assert-CloneConnectSwitch $switch @($Snapshot.members) ([guid]$source)
    if(@($Snapshot.members|Where-Object {$_.VMId -ceq $server}).Count -ne 1 -or
       @($Snapshot.members|Where-Object {$_.VMId -ceq $source}).Count -ne 1){throw 'Membres historiques de fixture absents.'}
    $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach($entry in @($Snapshot.guestReads)){
        if($null -eq $entry -or $entry.readMethod -cne 'PowerShellDirect' -or $entry.complete -ne $true -or
           $entry.vmId -cnotin @($source,$server) -or $null -eq $entry.addresses -or
           -not $seen.Add([string]$entry.vmId) -or '192.0.2.3' -in @($entry.addresses)){
            throw 'Lecture des adresses de fixture absente, ambiguë ou conflictuelle.'
        }
        $wanted=if($entry.vmId -ceq $source){'KVP-P0-CLIENT'}else{'KVP-P0-SERVER'}
        $wantedIp=if($entry.vmId -ceq $source){'192.0.2.2'}else{'192.0.2.1'}
        $member=@($Snapshot.members|Where-Object {$_.VMId -ceq $entry.vmId})
        if($entry.computer -cne $wanted -or $member.Count -ne 1 -or $entry.mac -cne $member[0].MacAddress -or
           $wantedIp -cnotin @($entry.addresses)){throw 'Identité, MAC ou adresse historique différente.'}
        foreach($address in @($entry.addresses)){
            $ip=$null;if(-not [Net.IPAddress]::TryParse([string]$address,[ref]$ip)){throw 'Adresse invitée non lisible.'}
            if($ip.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetworkV6 -and $ip.IsIPv4MappedToIPv6){$ip=$ip.MapToIPv4()}
            if($ip.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork -and $ip.ToString() -ceq '192.0.2.3'){
                throw 'Adresse de fixture déjà utilisée.'
            }
        }
    }
    if($seen.Count -ne 2){throw 'Lecture de tous les membres historiques requise.'}
    $macs=@($Snapshot.guestReads|ForEach-Object {$_.mac})+@($Snapshot.clone.mac)
    $macSet=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach($mac in $macs){if([string]$mac -cnotmatch '^[0-9A-F]{12}$' -or $mac -ceq '000000000000' -or
        (([Convert]::ToInt32($mac.Substring(0,2),16) -band 1) -ne 0) -or -not $macSet.Add([string]$mac)){
        throw 'MAC de fixture absente, invalide ou dupliquée.'}}
}

function Assert-CloneConnectFixtureUnchanged($Before,$After) {
    Assert-CloneConnectFixtureSnapshot $Before;Assert-CloneConnectFixtureSnapshot $After
    if(($Before|ConvertTo-Json -Depth 20 -Compress) -cne ($After|ConvertTo-Json -Depth 20 -Compress)){
        throw 'État de fixture modifié entre observation et mutation simulée.'
    }
}

function Assert-CloneConnectFixtureRollback($Expected,$Current) {
    [guid]$interfaceId=[guid]::Empty
    if($null -eq $Expected -or $null -eq $Current -or $Expected.scope -cne 'FIXTURE_ONLY' -or
       $Expected.vmId -cne '371a79f4-724c-47d5-ba99-501df8ea3db9' -or $Expected.address -cne '192.0.2.3' -or
       $Expected.prefix -ne 24 -or $Expected.switchId -cne '36845542-86df-429a-bedf-792474872bfa' -or
       -not [guid]::TryParse([string]$Expected.interfaceGuid,[ref]$interfaceId) -or $interfaceId -eq [guid]::Empty -or
       [string]$Expected.mac -cnotmatch '^[0-9A-F]{12}$' -or $Expected.mac -ceq '000000000000' -or
       (([Convert]::ToInt32($Expected.mac.Substring(0,2),16) -band 1) -ne 0) -or
       $Expected.dhcpEnabled -ne $false -or $null -eq $Expected.otherAddresses -or $null -eq $Expected.ipv6 -or $null -eq $Expected.routes -or
       $null -eq $Expected.dns -or $null -eq $Expected.gateways -or @($Expected.dns).Count -ne 0 -or @($Expected.gateways).Count -ne 0 -or
       ($Expected|ConvertTo-Json -Depth 10 -Compress) -cne ($Current|ConvertTo-Json -Depth 10 -Compress)){
        throw 'Rollback de fixture refusé sur divergence.'
    }
}

function New-CloneConnectFixtureReservation([string]$Directory,$Snapshot) {
    Assert-CloneConnectFixtureSnapshot $Snapshot
    $root=(Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../../.tmp/ssl01')).Path
    $item=Get-Item -LiteralPath $Directory -Force -ErrorAction Stop
    if(-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
       -not $item.FullName.StartsWith($root+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)){
        throw 'Répertoire de fixture hors périmètre.'
    }
    for($p=$item;$null -ne $p;$p=$p.Parent){if($p.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Ancêtre de fixture redirigé.'}}
    $operator=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value;$acl=Get-Acl -LiteralPath $item.FullName
    if(-not $acl.AreAccessRulesProtected -or $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -cne $operator -or
       @($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])|Where-Object {$_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin @($operator,'S-1-5-18')}).Count){throw 'ACL de fixture non protégée.'}
    $lock=Join-Path $item.FullName 'fixture-reservation.lock';$journal=Join-Path $item.FullName 'fixture-reservation.jsonl'
    if((Test-Path -LiteralPath $lock) -or (Test-Path -LiteralPath $journal)){throw 'Réservation de fixture déjà présente.'}
    $held=[IO.FileStream]::new($lock,[IO.FileMode]::CreateNew,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None,4096,[IO.FileOptions]::WriteThrough)
    try {
        $row=@{scope='FIXTURE_ONLY';step='fixture_reservation_recorded';address='192.0.2.3';prefix=24;gateway=$null;dns=@()}|ConvertTo-Json -Compress
        $bytes=[Text.UTF8Encoding]::new($false).GetBytes($row+"`n")
        $file=[IO.FileStream]::new($journal,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read,4096,[IO.FileOptions]::WriteThrough)
        try{$file.Write($bytes,0,$bytes.Length);$file.Flush($true)}finally{$file.Dispose()}
        [pscustomobject]@{scope='FIXTURE_ONLY';address='192.0.2.3';journal=$journal;lock=$lock;heldLock=$held}
    }catch{$held.Dispose();throw}
}
