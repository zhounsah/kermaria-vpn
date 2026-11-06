# Tests SYNTHETIQUES du vérificateur : aucune VM, aucun tunnel ni preuve native.
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
$fixtureDirectory=Join-Path $PSScriptRoot '../target/evidence-verifier-fixtures'
[void][IO.Directory]::CreateDirectory($fixtureDirectory)
$fixturePath=Join-Path $fixtureDirectory 'SYNTHETIC-positive.json'
$record=@{
    RunId='SYNTHETIC-verifier-test';Scenario='Positive';SourceRevision=('0'*40)
    Failure=$null;ProductConnected=$false;Preflight=@();Native=@();Teardown=@()
    BinaryHashes=@{'kvp-openvpn-windows-tunnel-lab.exe'=('0'*64);'kvp-openvpn-tunnel-grant-lab.exe'=('1'*64)}
}
foreach($side in 'server','wpf'){
    $role=if($side -eq 'server'){1}else{2};$ownIp="10.253.125.$role";$peerIp="10.253.125.$(3-$role)"
    $record.Preflight+=@{
        Side=$side;ClockOffsetSeconds=0
        VmId=if($role -eq 1){'c31f4734-7a60-4851-8925-a4c70175a0e1'}else{'f3449f28-bf6d-44e1-9041-d376dcfae087'}
        CheckpointId=if($role -eq 1){'90cdfe00-15ff-4113-8615-d5c66b6ace3b'}else{'7d15dee1-446c-4d1e-9fd6-4eea5ba3e05d'}
        PrivateSwitches=if($role -eq 1){@('b1d46dbf-e293-474a-a455-07abfa885d3d','f0e42b40-096d-4807-aa63-e3dc077f5a96')}else{@('f0e42b40-096d-4807-aa63-e3dc077f5a96')}
        Guest=@{SecureBoot=$true;TapIndex=$role}
    }
    foreach($sample in 20,45){
        $record.Native+=@{
            Side=$side;SampleAfterSeconds=$sample;ControllerExited=$false;ControllerPid=(100+$role)
            PingSource=$ownIp;PingTarget=$peerIp;PingExit=0;PingReplies=3
            OpenVpn=@(@{ProcessId=(200+$role);ParentProcessId=(100+$role)})
            Tap=@(@{Status='Up'});Addresses=@(@{IPAddress=$ownIp;PrefixLength=30})
            Routes=@('10.253.125.0/30',"$ownIp/32",'10.253.125.3/32') | ForEach-Object {@{InterfaceIndex=$role;DestinationPrefix=$_;NextHop='0.0.0.0'}}
            Concurrent=@{ExitCode=1;AlreadyExists=$true;OwnerStillRunning=$true}
        }
    }
    $record.Teardown+=@{
        Side=$side;BaselineRestored=$true;Before='SYNTHETIC';After='SYNTHETIC';OpenVpnRemaining=0
        PrivateKeyRemaining=$false;IssuerKeyRemaining=$false;ActiveMarkerRemaining=$false;SecureBoot=$true
        ExitCode=0;ReplayExitCode=1;StopRequestedUtc='2026-11-06T12:00:00Z';ExitedUtc='2026-11-06T12:00:01Z'
        RuntimeDiagnostics=@('Tls13','Aes256Gcm','Initialization')
        PostStop=@{ExitCode=1;Replies=0;TunnelRoutes=0}
        Markers=@('LAB_ONLY admission=kermaria_policy_v2 control_session_verified=false product_connected=false','LAB_ONLY tls13=true aes256gcm=true backend_state_observed=true product_connected=false','LAB_ONLY stopped=true reaped=true product_connected=false')
        ReplayMarkers=@('LAB_ONLY rust_tunnel=failed error=AlreadyExists')
    }
}
$json=$record | ConvertTo-Json -Depth 12
function Verify-Fixture($fixture){
    $fixture | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $fixturePath -Encoding utf8
    & (Join-Path $PSScriptRoot 'Test-PolicyTunnelEvidence.ps1') -Path $fixturePath | Out-Null
}
Verify-Fixture ($json | ConvertFrom-Json)
$mutations=@{
    ProductConnected={param($r) $r.ProductConnected=$true}
    MissingHandshake={param($r) $r.Teardown[0].Markers=@()}
    ForeignVm={param($r) $r.Preflight[0].VmId='foreign'}
    ForeignSwitch={param($r) $r.Preflight[0].PrivateSwitches=@('foreign')}
    MissingCheckpoint={param($r) $r.Preflight[0].CheckpointId='missing'}
    BaselineMismatch={param($r) $r.Teardown[0].After='different'}
    ActiveOwner={param($r) $r.Teardown[0].ActiveMarkerRemaining=$true}
    ResidualTraffic={param($r) $r.Teardown[0].PostStop.Replies=1}
    ResidualRoute={param($r) $r.Teardown[0].PostStop.TunnelRoutes=1}
    WrongPrefix={param($r) $r.Native[0].Routes[0].DestinationPrefix='10.99.0.0/30'}
    WrongAddress={param($r) $r.Native[0].Addresses[0].IPAddress='10.253.125.2'}
    WrongPingSource={param($r) $r.Native[0].PingSource='198.18.20.1'}
    MissingSustainedSample={param($r) $r.Native=@($r.Native | Where-Object SampleAfterSeconds -eq 20)}
    WrongBackendOwner={param($r) $r.Native[0].OpenVpn[0].ParentProcessId=999}
    DeadConcurrentOwner={param($r) $r.Native[0].Concurrent.OwnerStillRunning=$false}
    NoStopRequest={param($r) $r.Teardown[0].StopRequestedUtc=$null}
}
foreach($name in $mutations.Keys){
    $fixture=$json | ConvertFrom-Json
    & $mutations[$name] $fixture
    $rejected=$false
    try{Verify-Fixture $fixture}catch{$rejected=$true}
    if(-not $rejected){throw "Synthetic invalid fixture accepted: $name"}
}
[pscustomobject]@{Result='PASS';Kind='SYNTHETIC verifier tests only';ValidFixtures=1;RejectedMutations=$mutations.Count;NativeTunnelProven=$false}
