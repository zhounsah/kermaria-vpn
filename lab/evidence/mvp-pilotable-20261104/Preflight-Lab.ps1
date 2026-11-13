$ErrorActionPreference='Stop'
$roles=@(
    [pscustomobject]@{Role='QUAL';VmId=[guid]'40900de7-8bf6-434e-8575-e626c52ecd14';VmName='KVP-P10-NDIS-QUAL-01';Guest='KVP-P10-NDISQ1';Cred='KVPNDISQual.cred.xml';Mac='C6-6D-DD-FE-5A-FB';Instance='ROOT\DEVGEN\{E1990899-7114-4F41-849B-3DEDF0E56199}';SysHash='178BFB042BEDAF3BC8A8947DDFAC767A264BE54FAB8B73A68FB0E4CC683C5D7E'},
    [pscustomobject]@{Role='C2';VmId=[guid]'69cc8775-23ae-4651-90e7-1804cf8ad68b';VmName='KVP-P10D-C2-DISPOSABLE-20261104';Guest='KVP-P10D-C2';Cred='KVPC2Disposable.cred.xml';Mac='BA-E8-34-21-9C-57';Instance='ROOT\DEVGEN\{7BE5C70E-7AA8-C14A-B9DF-FED88F087314}';SysHash='99BA3F191D22E902A649D56FBB47F3EB6626CA6337A6B91FEC60513BCC97E267'}
)
$results=foreach($role in $roles){
    $cred=Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA ('KermariaVPN\'+$role.Cred))
    Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $cred,$role -ScriptBlock {
        param($cred,$role)
        $vm=Get-VM -Id $role.VmId
        if($vm.Name -ne $role.VmName -or $vm.State -ne 'Running'){throw 'Lab VM identity/state mismatch'}
        $nics=@(Get-VMNetworkAdapter -VM $vm|Select-Object Name,SwitchName,SwitchId,MacAddress)
        $checkpoints=@(Get-VMSnapshot -VM $vm|Select-Object Id,Name,CreationTime)
        $guest=Invoke-Command -VMId $vm.Id -Credential $cred -ArgumentList $role -ScriptBlock {
            param($role)
            if($env:COMPUTERNAME -ne $role.Guest){throw 'Lab guest mismatch'}
            $pnp=Get-PnpDevice -InstanceId $role.Instance -ErrorAction Stop
            $nic=Get-NetAdapter|Where-Object MacAddress -eq $role.Mac
            $driver=Get-CimInstance Win32_SystemDriver -Filter "Name='KermariaVpnLab'"
            $service=Get-CimInstance Win32_Service -Filter "Name='KermariaVpnLabAgent'"
            $sysHash=if($driver){(Get-FileHash -LiteralPath $driver.PathName -Algorithm SHA256).Hash}else{$null}
            $routes=@(Get-NetRoute -AddressFamily IPv4|Where-Object DestinationPrefix -eq '0.0.0.0/0'|Select-Object DestinationPrefix,NextHop,InterfaceIndex)
            $forward=@(Get-NetIPInterface|Where-Object Forwarding -ne 'Disabled'|Select-Object InterfaceAlias,AddressFamily,Forwarding)
            $certs=@(foreach($store in @('Root','My')){Get-ChildItem -Path ('Cert:\LocalMachine\'+$store)|Where-Object Subject -like '*Kermaria*'|Select-Object @{N='Store';E={$store}},Thumbprint,NotBefore,NotAfter,HasPrivateKey})
            [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');Computer=$env:COMPUTERNAME;PnP=($pnp|Select-Object InstanceId,Status,Problem);Miniport=@($nic|Select-Object Name,ifIndex,MacAddress,Status);Driver=($driver|Select-Object Name,State,PathName);SysHash=$sysHash;Service=($service|Select-Object Name,State,StartMode,StartName,PathName);DefaultRoutes=$routes;ForwardingEnabled=$forward;LabCertificates=$certs}
        }
        [pscustomobject]@{Role=$role.Role;VM=($vm|Select-Object Name,Id,State);NICs=$nics;Checkpoints=$checkpoints;Guest=$guest;ExpectedSysHash=$role.SysHash}
    }
}
$relayCred=Import-Clixml -LiteralPath (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPP10Server.cred.xml')
$relay=Invoke-Command -ComputerName 'KERMARIA-SRV-01.home.bzh' -ArgumentList $relayCred -ScriptBlock {
    param($cred)
    $vm=Get-VM -Id ([guid]'c31f4734-7a60-4851-8925-a4c70175a0e1')
    if($vm.Name -ne 'KVP-P10-SERVER' -or $vm.State -ne 'Running'){throw 'Relay VM mismatch'}
    $nics=@(Get-VMNetworkAdapter -VM $vm|Select-Object Name,SwitchName,SwitchId,MacAddress)
    $guest=Invoke-Command -VMId $vm.Id -Credential $cred -ScriptBlock {
        [pscustomobject]@{Computer=$env:COMPUTERNAME;UDP4433=@(Get-NetUDPEndpoint -LocalPort 4433 -ErrorAction SilentlyContinue|Select-Object LocalAddress,OwningProcess);TCP18080=@(Get-NetTCPConnection -LocalPort 18080 -State Listen -ErrorAction SilentlyContinue|Select-Object LocalAddress,OwningProcess);DefaultRoutes=@(Get-NetRoute -AddressFamily IPv4|Where-Object DestinationPrefix -eq '0.0.0.0/0'|Select-Object DestinationPrefix,NextHop,InterfaceIndex);ForwardingEnabled=@(Get-NetIPInterface|Where-Object Forwarding -ne 'Disabled'|Select-Object InterfaceAlias,AddressFamily,Forwarding)}
    }
    [pscustomobject]@{VM=($vm|Select-Object Name,Id,State);NICs=$nics;Guest=$guest}
}
$out=[pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');Mode='LAB_ONLY';Clients=@($results);Relay=$relay}
$out|ConvertTo-Json -Depth 12|Set-Content -LiteralPath (Join-Path $PSScriptRoot 'preflight-readonly.json') -Encoding utf8
$out|Select-Object Utc,Mode,@{N='ClientSummary';E={@($_.Clients|ForEach-Object {[pscustomobject]@{Role=$_.Role;VM=$_.VM.Name;PnP=$_.Guest.PnP.Status;Miniport=$_.Guest.Miniport;SysHashMatch=($_.Guest.SysHash -eq $_.ExpectedSysHash);Service=$_.Guest.Service.State;DefaultRoutes=$_.Guest.DefaultRoutes;ForwardingEnabled=$_.Guest.ForwardingEnabled}})}},@{N='RelaySummary';E={[pscustomobject]@{VM=$_.Relay.VM.Name;UDP4433=$_.Relay.Guest.UDP4433;TCP18080=$_.Relay.Guest.TCP18080;DefaultRoutes=$_.Relay.Guest.DefaultRoutes;ForwardingEnabled=$_.Relay.Guest.ForwardingEnabled}}}|ConvertTo-Json -Depth 8
