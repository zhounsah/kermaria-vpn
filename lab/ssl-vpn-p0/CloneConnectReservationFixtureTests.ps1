#requires -Version 7.2
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'CloneConnectReservationFixture.ps1')
. (Join-Path $PSScriptRoot 'CloneConnectNativeJournal.ps1')
function MustRefuse([scriptblock]$action){try{& $action}catch{return};throw 'La fixture aurait dû être refusée.'}
function CopyFixture($value){return ($value|ConvertTo-Json -Depth 20|ConvertFrom-Json -AsHashtable)}
function Member([string]$id,[string]$name,[string]$mac){[ordered]@{SwitchId='36845542-86df-429a-bedf-792474872bfa';VMId=$id;VMName=$name;ResolvedVMId=$id;ResolvedVMName=$name;MacAddress=$mac}}
$source='6ea7a841-899e-4635-be76-39f0795ee371';$server='fde67366-90b7-412e-a5ed-c056b5071df2'
$snapshot=[ordered]@{scope='FIXTURE_ONLY';identityAttested=$true;sourceSidSha256='25B00B6AA814F4BD9A8470EF7F37F526A8A9A739AF053337861129E082E7C7E3';
    switchId='36845542-86df-429a-bedf-792474872bfa';switchType='Private';
    members=@((Member $source 'KVP-SSL-P0-CLIENT' '020000000001'),(Member $server 'KVP-SSL-P0-SERVER' '020000000002'));
    guestReads=@([ordered]@{vmId=$source;computer='KVP-P0-CLIENT';readMethod='PowerShellDirect';complete=$true;mac='020000000001';addresses=@('192.0.2.2')},
        [ordered]@{vmId=$server;computer='KVP-P0-SERVER';readMethod='PowerShellDirect';complete=$true;mac='020000000002';addresses=@('192.0.2.1')});
    clone=[ordered]@{vmId='371a79f4-724c-47d5-ba99-501df8ea3db9';vmName='KVP-SSL-P0-CLIENT-CLONE';computer='KVP-P0-CLONE1';
        domain=$false;admin=$true;secureBoot=$true;tpmReady=$true;machineSidSha256=('A'*64);readMethod='PowerShellDirect';connectedSwitch='';
        configComplete=$true;interfaceGuid='11111111-2222-3333-4444-555555555555';mac='020000000003';hostMac='020000000003';
        addresses=@([ordered]@{address='169.254.10.11';prefix=16;origin='WellKnown'});ipv6=@();dns=@();gateways=@();dhcpEnabled=$false}}
Assert-CloneConnectFixtureSnapshot $snapshot
foreach($kind in @('no-attestation','same-sid','missing-member','wrong-switch','missing-read','other-method','conflict-source','conflict-server','conflict-mapped',
                   'duplicate-mac','host-mac-mismatch','unknown-clone-state','dns','gateway','dhcp','preexisting-ip')){
    $changed=CopyFixture $snapshot
    switch($kind){
        'no-attestation' {$changed.identityAttested=$false}
        'same-sid' {$changed.clone.machineSidSha256=$changed.sourceSidSha256}
        'missing-member' {$changed.members=@($changed.members[0])}
        'wrong-switch' {$changed.switchType='External'}
        'missing-read' {$changed.guestReads=@($changed.guestReads[0])}
        'other-method' {$changed.guestReads[0].readMethod='HyperVCache'}
        'conflict-source' {$changed.guestReads[0].addresses+= '192.0.2.3'}
        'conflict-server' {$changed.guestReads[1].addresses+= '192.0.2.3'}
        'conflict-mapped' {$changed.guestReads[1].addresses+= '::ffff:192.0.2.3'}
        'duplicate-mac' {$changed.clone.mac='020000000001';$changed.clone.hostMac='020000000001'}
        'host-mac-mismatch' {$changed.clone.hostMac='020000000004'}
        'unknown-clone-state' {$changed.clone.configComplete=$false}
        'dns' {$changed.clone.dns=@('192.0.2.1')}
        'gateway' {$changed.clone.gateways=@('192.0.2.1')}
        'dhcp' {$changed.clone.dhcpEnabled=$true}
        'preexisting-ip' {$changed.clone.addresses+=@{address='192.0.2.3';prefix=24;origin='Manual'}}
    }
    try {Assert-CloneConnectFixtureSnapshot $changed;throw "Fixture $kind acceptée."}
    catch {if($_.Exception.Message -like 'Fixture * acceptée.'){throw}}
}
Assert-CloneConnectFixtureUnchanged $snapshot $snapshot
$modified=CopyFixture $snapshot;$modified.clone.interfaceGuid='11111111-2222-3333-4444-555555555556'
MustRefuse {Assert-CloneConnectFixtureUnchanged $snapshot $modified}
$rollback=[ordered]@{scope='FIXTURE_ONLY';vmId='371a79f4-724c-47d5-ba99-501df8ea3db9';interfaceGuid='11111111-2222-3333-4444-555555555555';
    switchId='36845542-86df-429a-bedf-792474872bfa';mac='020000000003';address='192.0.2.3';prefix=24;dhcpEnabled=$false;
    otherAddresses=@('169.254.10.11/16');ipv6=@();routes=@('192.0.2.0/24');dns=@();gateways=@()}
Assert-CloneConnectFixtureRollback $rollback $rollback
foreach($case in @(@('mac','020000000004'),@('interfaceGuid','11111111-2222-3333-4444-555555555556'),
    @('switchId','03978b61-ee8f-4785-9566-8b31a4205fbe'),@('address','192.0.2.4'),@('prefix',16),
    @('vmId','6ea7a841-899e-4635-be76-39f0795ee371'),@('dhcpEnabled',$true),@('routes',@('192.0.2.0/24','203.0.113.0/24')),
    @('dns',@('192.0.2.1')),@('gateways',@('192.0.2.1')))){
    $divergent=CopyFixture $rollback;$divergent[$case[0]]=$case[1];MustRefuse {Assert-CloneConnectFixtureRollback $rollback $divergent}
}
$base=(Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../../.tmp/ssl01')).Path
$dir=Join-Path $base ('connect-fixture-'+[guid]::NewGuid().ToString('N'))
$operator=[Security.Principal.WindowsIdentity]::GetCurrent().User;$security=[Security.AccessControl.DirectorySecurity]::new();$security.SetAccessRuleProtection($true,$false);$security.SetOwner($operator)
foreach($sid in @($operator,[Security.Principal.SecurityIdentifier]::new('S-1-5-18'))){$security.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))}
[IO.FileSystemAclExtensions]::Create([IO.DirectoryInfo]::new($dir),$security)|Out-Null
if((Get-ChildItem -LiteralPath $dir -Force).Count -ne 0){throw 'Réservation annoncée avant écriture.'}
$unready=CopyFixture $snapshot;$unready.guestReads[0].addresses+='192.0.2.3'
MustRefuse {New-CloneConnectFixtureReservation $dir $unready}
if((Get-ChildItem -LiteralPath $dir -Force).Count -ne 0){throw 'Réservation écrite malgré conflit.'}
$fixture=New-CloneConnectFixtureReservation $dir $snapshot
try {
    $entry=Get-Content -LiteralPath $fixture.journal -Raw|ConvertFrom-Json
    if($fixture.scope -cne 'FIXTURE_ONLY' -or $entry.step -cne 'fixture_reservation_recorded' -or
       $entry.address -cne '192.0.2.3' -or $entry.prefix -ne 24 -or @($entry.dns).Count -ne 0 -or $null -ne $entry.gateway){throw 'Journal de fixture incohérent.'}
    MustRefuse {New-CloneConnectFixtureReservation $dir $snapshot}
    MustRefuse {$f=[IO.FileStream]::new($fixture.lock,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None);$f.Dispose()}
}finally{$fixture.heldLock.Dispose()}
MustRefuse {New-CloneConnectFixtureReservation $dir $snapshot}
$nativeJournal=Open-CloneConnectJournal $dir ('b'*32) 'FIXTURE_ONLY'
try {
    if((Get-Item -LiteralPath $nativeJournal.journalPath).Length -ne 0){throw 'Réservation annoncée avant écriture.'}
    Add-CloneConnectJournal $nativeJournal 'reservation_intent' @{address='192.0.2.3';prefix=24}
    Add-CloneConnectJournal $nativeJournal 'reservation_recorded' @{address='192.0.2.3';prefix=24}
    $records=@(Get-Content -LiteralPath $nativeJournal.journalPath|ForEach-Object {$_|ConvertFrom-Json})
    if($records[-1].step -cne 'reservation_recorded' -or $records[-1].details.address -cne '192.0.2.3' -or $records[-1].scope -cne 'FIXTURE_ONLY'){throw 'Journal natif de fixture incomplet.'}
    MustRefuse {Open-CloneConnectJournal $dir ('c'*32) 'FIXTURE_ONLY'}
    foreach($step in @('connect_intent','connect_confirmed','address_intent','address_confirmed')){Add-CloneConnectJournal $nativeJournal $step @{address='192.0.2.3'}}
}finally{Close-CloneConnectJournal $nativeJournal}
MustRefuse {Open-CloneConnectJournal $dir ('c'*32) 'FIXTURE_ONLY'}
$reopened=Open-CloneConnectRecordedJournal $dir ('b'*32) 'FIXTURE_ONLY'
try {Add-CloneConnectJournal $reopened 'rollback_intent' @{address='192.0.2.3'}}finally{Close-CloneConnectJournal $reopened}
MustRefuse {Open-CloneConnectRecordedJournal $dir ('b'*32) 'FIXTURE_ONLY'}
'PASS fixtures P0 : lectures complètes, SID/MAC/IP, conflit, journal durable, verrou exclusif et refus de rollback ; aucune VM'
