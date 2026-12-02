[CmdletBinding()]
param([Parameter(Mandatory)][string]$EvidenceDirectory)
$ErrorActionPreference='Stop'
$stage=Get-Content -LiteralPath (Join-Path $EvidenceDirectory 'password-reconnect-component-staged.json') -Raw | ConvertFrom-Json
$connect=Get-Content -LiteralPath (Join-Path $EvidenceDirectory 'client-service-connect.json') -Raw | ConvertFrom-Json -AsHashtable
if($stage.computer -cne 'KVP-P0-CLIENT' -or $stage.operation -notmatch '^[a-f0-9]{32}$' -or
    $stage.guestDir -cne "C:\Kermaria-P0-Staging\PasswordReconnect-dad24c3c-$($stage.operation)" -or
    $connect.state -cne 'Connected' -or $connect.transport -cne 'tls_tcp' -or $connect.profileHash -cne '06933B8243B12883CA5F9DF68EC7A99B4101B09C21B6C1742CD667438DA10F20') {throw 'Préconditions de connexion non confirmées.'}
$out=Join-Path $EvidenceDirectory 'password-reconnect-cut-and-traffic.json'
if(Test-Path -LiteralPath $out){throw 'Preuve de coupure déjà présente.'}
$request=@{directory=$stage.guestDir;candidate=$stage.candidateSha256;signer=$stage.signer;profileHash=$connect.profileHash}
$result=& (Join-Path $PSScriptRoot 'Invoke-P0Guest.ps1') -Role Client -EvidenceDirectory '.tmp/ssl-lead/receipts' -ArgumentList $request -ScriptBlock {
    param($request)
    $ErrorActionPreference='Stop'
    if(-not ('P0ReconnectNativePipe' -as [type])){
        Add-Type -TypeDefinition @'
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class P0ReconnectNativePipe {
    [DllImport("kernel32.dll", SetLastError = true)] public static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint pid);
}
'@
    }
    function Pipe([string]$operation){
        $rights=[IO.Pipes.PipeAccessRights]'ReadData, WriteData, ReadAttributes, ReadExtendedAttributes, ReadPermissions, Synchronize'
        $pipe=[IO.Pipes.NamedPipeClientStream]::new('.','KermariaVpnClientControlV1',$rights,[IO.Pipes.PipeOptions]::Asynchronous,[Security.Principal.TokenImpersonationLevel]::Impersonation,[IO.HandleInheritability]::None)
        try{
            $pipe.Connect(10000);[uint32]$pidValue=0;$s=Get-CimInstance Win32_Service -Filter "Name='KermariaVpnClientService'"
            if(-not [P0ReconnectNativePipe]::GetNamedPipeServerProcessId($pipe.SafePipeHandle,[ref]$pidValue) -or $pidValue -ne $s.ProcessId -or $s.State -cne 'Running' -or $s.StartName -cne 'LocalSystem'){throw 'Superviseur non confirmé.'}
            $reader=[IO.StreamReader]::new($pipe,[Text.UTF8Encoding]::new($false,$true),$false,4096,$true);$writer=[IO.StreamWriter]::new($pipe,[Text.UTF8Encoding]::new($false,$true),4096,$true)
            try{$challenge=$reader.ReadLineAsync();if(-not $challenge.Wait(4000) -or $challenge.Result -notmatch '^[A-Fa-f0-9]{64}$'){throw 'Défi absent.'};$writer.WriteLine((@{Version=1;Challenge=$challenge.Result;Operation=$operation}|ConvertTo-Json -Compress));$writer.Flush();$line=$reader.ReadLineAsync();if(-not $line.Wait(15000) -or $line.Result.Length -gt 131072){throw 'Réponse IPC absente.'};$r=$line.Result|ConvertFrom-Json;if($r.Version -ne 1 -or $r.Mode -cne 'ACTIVE_CANDIDATE' -or $r.Result -cne 'accepted'){throw 'Réponse IPC refusée.'};return $r}finally{$reader.Dispose();$writer.Dispose()}
        }finally{$pipe.Dispose()}
    }
    function Traffic {
        $client=[Net.Sockets.TcpClient]::new([Net.Sockets.AddressFamily]::InterNetwork)
        try{$client.Client.Bind([Net.IPEndPoint]::new([Net.IPAddress]::Parse('198.51.100.100'),0));$pending=$client.BeginConnect('198.51.100.2',53,$null,$null);if(-not $pending.AsyncWaitHandle.WaitOne(3000)){return $false};try{$client.EndConnect($pending);return $client.Connected}catch{return $false}}finally{$client.Dispose()}
    }
    $dll='C:\Program Files\Kermaria VPN\Client\service\Kermaria.Agent.dll';$sig=Get-AuthenticodeSignature -LiteralPath $dll
    if((Get-FileHash -LiteralPath $dll).Hash -cne $request.candidate -or $sig.Status -ne 'Valid' -or $sig.SignerCertificate.Thumbprint -cne $request.signer){throw 'Candidat actif non confirmé.'}
    if(@(Get-CimInstance Win32_Process -Filter "Name LIKE 'TapReleaseProbe%'").Count){throw 'Sonde encore active.'}
    $id=[guid]'517ae14c-abd5-4c58-9623-0ce297de9ea6';$tapId=[guid]'699625ba-fa19-4967-a855-582999631d22'
    $net=@(Get-NetAdapter -IncludeHidden | Where-Object {[guid]$_.InterfaceGuid -eq $id});$tap=@(Get-NetAdapter -IncludeHidden | Where-Object {[guid]$_.InterfaceGuid -eq $tapId})
    if($net.Count -ne 1 -or $net[0].Status -ne 'Up' -or $net[0].InterfaceDescription -notlike '*Hyper-V Network Adapter*' -or $tap.Count -ne 1 -or $tap[0].Status -ne 'Up'){throw 'Interfaces P0 non confirmées.'}
    $before=Pipe 'Status';$info=Pipe 'ClientInfo';$matching=@($info.Info.Profiles | Where-Object {$_.ProfileHash -ceq $request.profileHash})
    if($before.State -cne 'Connected' -or $before.Transport -cne 'tls_tcp' -or -not $before.ConnectedAt -or $matching.Count -ne 1 -or -not(Traffic)){throw 'Trafic initial non confirmé.'}
    $initialStarted=[DateTimeOffset]$before.ConnectedAt
    $journal=Join-Path $request.directory 'transport-cut.jsonl'
    $log=[IO.FileStream]::new($journal,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::Read,4096,[IO.FileOptions]::WriteThrough)
    function Record([string]$step,[object]$detail){$bytes=[Text.UTF8Encoding]::new($false).GetBytes((@{utc=[DateTimeOffset]::UtcNow.ToString('o');step=$step;detail=$detail}|ConvertTo-Json -Depth 8 -Compress)+"`n");$log.Write($bytes,0,$bytes.Length);$log.Flush($true)}
    $restored=$false;$cutError=$null;$cutAt=[DateTimeOffset]::UtcNow
    try{
        Record 'cut_intent' @{interface=$id.ToString('D');initialStarted=$initialStarted.ToString('o')}
        Disable-NetAdapter -InterfaceIndex $net[0].ifIndex -Confirm:$false -ErrorAction Stop
        $disabled=Get-NetAdapter -InterfaceIndex $net[0].ifIndex -IncludeHidden
        if([guid]$disabled.InterfaceGuid -ne $id -or $disabled.Status -ne 'Disabled'){throw 'Désactivation non confirmée.'}
        Record 'disabled' @{status=$disabled.Status.ToString()}
        Start-Sleep -Seconds 20
    }catch{$cutError=$_.Exception.GetType().Name}
    finally{
        try{
            $current=Get-NetAdapter -InterfaceIndex $net[0].ifIndex -IncludeHidden
            if([guid]$current.InterfaceGuid -ne $id){throw 'Interface transport changée.'}
            if($current.Status -eq 'Disabled'){Enable-NetAdapter -InterfaceIndex $net[0].ifIndex -Confirm:$false -ErrorAction Stop}
            $limit=[DateTime]::UtcNow.AddSeconds(20)
            do{$current=Get-NetAdapter -InterfaceIndex $net[0].ifIndex -IncludeHidden;if([guid]$current.InterfaceGuid -ne $id){throw 'Interface transport changée.'};if($current.Status -eq 'Up'){break};Start-Sleep -Seconds 1}while([DateTime]::UtcNow -lt $limit)
            $restored=$current.Status -eq 'Up';Record 'transport_restored' @{status=$current.Status.ToString();confirmed=$restored}
        }catch{$cutError='transport_restore_unconfirmed';try{Record 'transport_restore_failed' @{type=$_.Exception.GetType().Name}}catch{}}
    }
    $observations=@();$trafficAfter=$false;$reconnected=$false
    if($restored -and -not $cutError){
        $limit=[DateTime]::UtcNow.AddSeconds(180)
        do{
            try{$s=Pipe 'Status';$details=Pipe 'SessionStatus';$observations+=@([pscustomobject]@{utc=[DateTimeOffset]::UtcNow.ToString('o');state=$s.State;transport=$s.Transport;connectedAt=$s.ConnectedAt;reason=$details.Session.DisconnectReason});if($s.State -ceq 'Connected' -and $s.Transport -ceq 'tls_tcp' -and $s.ConnectedAt -and [DateTimeOffset]$s.ConnectedAt -gt $initialStarted){$trafficAfter=Traffic;if($trafficAfter){$reconnected=$true;break}}}catch{$observations+=@([pscustomobject]@{utc=[DateTimeOffset]::UtcNow.ToString('o');error=$_.Exception.GetType().Name})}
            Start-Sleep -Seconds 3
        }while([DateTime]::UtcNow -lt $limit)
    }
    Record 'outcome' @{transportRestored=$restored;error=$cutError;reconnected=$reconnected;traffic=$trafficAfter}
    $log.Dispose()
    [pscustomobject]@{computer=$env:COMPUTERNAME;utc=[DateTimeOffset]::UtcNow.ToString('o');cutAt=$cutAt.ToString('o');initialStarted=$initialStarted.ToString('o');transportRestored=$restored;error=$cutError;reconnected=$reconnected;traffic=$trafficAfter;observations=$observations;journal=$journal;journalSha256=(Get-FileHash -LiteralPath $journal).Hash}
}
$result | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $out -Encoding utf8
$result | ConvertTo-Json -Depth 12
if(-not $result.transportRestored -or $result.error -or -not $result.reconnected -or -not $result.traffic){throw 'Reconnexion ou restauration du transport non confirmée.'}
