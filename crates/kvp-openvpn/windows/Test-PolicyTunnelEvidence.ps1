# Vérification hors ligne des relevés natifs, sans mutation ni connexion VM.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Path)
$ErrorActionPreference='Stop'
$r=Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
function Require($condition,$message){if(-not $condition){throw $message}}
Require ($null -eq $r.Failure) 'Banc en échec'
Require ($r.ProductConnected -eq $false) 'Connected produit interdit'
Require (@($r.Preflight).Count -eq 2) 'Prévol incomplet'
Require (@($r.Teardown).Count -eq 2) 'Retour incomplet'
Require ($r.SourceRevision -cmatch '^[a-f0-9]{40}$') 'Revision source absente'
foreach($name in 'kvp-openvpn-windows-tunnel-lab.exe','kvp-openvpn-tunnel-grant-lab.exe'){
    Require ($r.BinaryHashes.$name -match '^[a-fA-F0-9]{64}$') 'Empreinte binaire absente'
}
foreach($side in 'server','wpf'){
    $pre=@($r.Preflight | Where-Object Side -eq $side)
    Require ($pre.Count -eq 1 -and $pre[0].Guest.SecureBoot -eq $true) 'Prévol ambigu ou Secure Boot absent'
    $vmId=if($side -eq 'server'){'c31f4734-7a60-4851-8925-a4c70175a0e1'}else{'f3449f28-bf6d-44e1-9041-d376dcfae087'}
    $checkpointId=if($side -eq 'server'){'90cdfe00-15ff-4113-8615-d5c66b6ace3b'}else{'7d15dee1-446c-4d1e-9fd6-4eea5ba3e05d'}
    Require ($pre[0].VmId -eq $vmId -and $pre[0].CheckpointId -eq $checkpointId -and [Math]::Abs($pre[0].ClockOffsetSeconds) -le 5) 'Identité, checkpoint ou horloge non corrélés'
    $switchIds=@($pre[0].PrivateSwitches | Sort-Object)
    $expectedSwitchIds=if($side -eq 'server'){@('b1d46dbf-e293-474a-a455-07abfa885d3d','f0e42b40-096d-4807-aa63-e3dc077f5a96')}else{@('f0e42b40-096d-4807-aa63-e3dc077f5a96')}
    Require (($switchIds -join ',') -ceq ($expectedSwitchIds -join ',')) 'Topologie privée inattendue'
    $t=@($r.Teardown | Where-Object Side -eq $side)
    Require ($t.Count -eq 1 -and -not $t[0].CleanupFailed) 'Retour en échec'
    $t=$t[0]
    Require ($t.BaselineRestored -eq $true -and $t.OpenVpnRemaining -eq 0) 'Baseline ou backend résiduel'
    Require ($null -ne $t.Before -and $t.Before -ceq $t.After) 'Snapshots baseline différents'
    Require ($t.PrivateKeyRemaining -eq $false -and $t.IssuerKeyRemaining -eq $false) 'Clé éphémère restante'
    Require ($t.SecureBoot -eq $true) 'Secure Boot final absent'
    if($r.Scenario -in @('Positive','Revoke','InvalidRefresh','LeaseExpiry')){
        Require (@($t.Markers | Where-Object {$_ -eq 'LAB_ONLY admission=kermaria_policy_v2 control_session_verified=false product_connected=false'}).Count -eq 1) 'Chemin v2 non démontré'
        Require ($t.Markers -contains 'LAB_ONLY tls13=true aes256gcm=true backend_state_observed=true product_connected=false') 'Handshake/état combinés absents'
        Require ($t.Markers -contains 'LAB_ONLY stopped=true reaped=true product_connected=false') 'Récolte non démontrée'
        Require ($t.ActiveMarkerRemaining -eq $false) 'Propriétaire actif restant ou non relevé'
        foreach($diagnostic in 'Tls13','Aes256Gcm','Initialization'){Require ($t.RuntimeDiagnostics -contains $diagnostic) 'Journal natif de négociation incomplet'}
        Require ($null -ne $t.PostStop -and $t.PostStop.ExitCode -ne 0 -and $t.PostStop.Replies -eq 0 -and $t.PostStop.TunnelRoutes -eq 0) 'Trafic ou route après arrêt'
        $samples=@($r.Native | Where-Object Side -eq $side)
        Require ($samples.Count -ge 1) 'Échantillon natif absent'
        $pids=@($samples.ControllerPid | Select-Object -Unique)
        Require ($pids.Count -eq 1 -and $pids[0] -gt 0) 'Contrôleur changé'
        $backendIds=@()
        foreach($n in $samples){
            Require ($n.ControllerExited -eq $false -and $n.PingExit -eq 0 -and $n.PingReplies -eq 3) 'Trafic natif non démontré'
            Require (@($n.OpenVpn).Count -eq 1 -and $n.OpenVpn[0].ParentProcessId -eq $n.ControllerPid) 'Propriétaire backend non corrélé'
            $backendIds+=$n.OpenVpn[0].ProcessId
            Require (@($n.Tap).Count -eq 1 -and $n.Tap[0].Status -eq 'Up') 'TAP non actif'
            Require (@($n.Routes).Count -eq 3 -and @($n.Routes | Where-Object {$_.InterfaceIndex -ne $pre[0].Guest.TapIndex -or $_.NextHop -ne '0.0.0.0'}).Count -eq 0) 'Routes TUN non corrélées'
            $ownIp=if($side -eq 'server'){'10.253.125.1'}else{'10.253.125.2'}
            $peerIp=if($side -eq 'server'){'10.253.125.2'}else{'10.253.125.1'}
            Require ($n.PingSource -eq $ownIp -and $n.PingTarget -eq $peerIp) 'Sources ICMP non corrélées'
            Require (@($n.Addresses | Where-Object {$_.IPAddress -eq $ownIp -and $_.PrefixLength -eq 30}).Count -eq 1) 'Adresse TUN absente'
            $prefixes=@($n.Routes.DestinationPrefix | Sort-Object)
            $expected=@('10.253.125.0/30',"$ownIp/32",'10.253.125.3/32') | Sort-Object
            Require (($prefixes -join ',') -ceq ($expected -join ',')) 'Préfixes natifs inattendus'
        }
        Require (@($backendIds | Select-Object -Unique).Count -eq 1) 'Backend changé'
    }
    if($r.Scenario -eq 'Positive'){
        Require (@($r.Native | Where-Object Side -eq $side).Count -eq 2 -and @($r.Native | Where-Object {$_.Side -eq $side -and $_.SampleAfterSeconds -eq 45}).Count -eq 1) 'Maintien natif incomplet'
        Require ($null -ne $t.StopRequestedUtc -and [datetime]$t.ExitedUtc -ge [datetime]$t.StopRequestedUtc) 'Arrêt demandé absent'
        Require ($t.ExitCode -eq 0 -and $t.ReplayExitCode -eq 1) 'Arrêt normal ou rejeu en échec'
        Require ($t.ReplayMarkers -contains 'LAB_ONLY rust_tunnel=failed error=AlreadyExists') 'Refus du rejeu absent'
        $c=@($r.Native | Where-Object {$_.Side -eq $side -and $_.SampleAfterSeconds -eq 20})[0].Concurrent
        Require ($c.ExitCode -eq 1 -and $c.AlreadyExists -eq $true -and $c.OwnerStillRunning -eq $true) 'Exclusion concurrente non démontrée'
    }elseif($r.Scenario -in @('Revoke','InvalidRefresh')){
        $v=@($r.Revocation | Where-Object Side -eq $side)
        Require ($v.Count -eq 1 -and $v[0].ExitCode -eq 1 -and $v[0].OpenVpnRemaining -eq 0 -and @($v[0].TunnelAddresses).Count -eq 0) 'Arrêt sur actualisation non démontré'
        Require ($v[0].ElapsedMilliseconds -ge 0 -and $v[0].ElapsedMilliseconds -le 12000) 'Délai de révocation hors borne'
        Require ($t.Markers -contains 'LAB_ONLY rust_tunnel=failed error=PermissionDenied') 'Refus fermé de politique absent'
    }elseif($r.Scenario -eq 'LeaseExpiry'){
        Require ($t.ExitCode -eq 1 -and $t.Markers -contains 'LAB_ONLY signed_lease_expired=true') 'Expiration non démontrée'
    }else{
        Require ($t.ExitCode -eq 1 -and -not ($t.Markers -match '^LAB_ONLY held_released_by_rust=true')) 'Admission négative non refusée'
    }
}
[pscustomobject]@{Result='PASS';Scenario=$r.Scenario;RunId=$r.RunId;ProductConnected=$false}
