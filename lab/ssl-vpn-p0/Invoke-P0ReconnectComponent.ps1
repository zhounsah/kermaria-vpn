[CmdletBinding()]
param([Parameter(Mandatory)][string]$EvidenceDirectory,[Parameter(Mandatory)][ValidateSet('Backup','Apply','Restore')][string]$Action)
$ErrorActionPreference='Stop'
$stage=Get-Content -LiteralPath (Join-Path $EvidenceDirectory 'password-reconnect-component-staged.json') -Raw | ConvertFrom-Json
$pre=Get-Content -LiteralPath (Join-Path $EvidenceDirectory 'password-reconnect-component-preflight.json') -Raw | ConvertFrom-Json -AsHashtable
$candidate=Get-Content -LiteralPath (Join-Path $EvidenceDirectory 'password-reconnect-component-signed-provenance.json') -Raw | ConvertFrom-Json
$old=@($pre.files | Where-Object path -CEQ 'Kermaria.Agent.dll'); $new=@($candidate.files | Where-Object path -CEQ 'Kermaria.Agent.dll')
if($stage.computer -cne 'KVP-P0-CLIENT' -or $stage.operation -notmatch '^[a-f0-9]{32}$' -or
    $stage.guestDir -cne "C:\Kermaria-P0-Staging\PasswordReconnect-dad24c3c-$($stage.operation)" -or
    $stage.signer -cne '77931DA59EA5084AA8538C084B816C2CBFEEA034' -or $stage.signature -cne 'Valid' -or
    $candidate.sourceCommit -cne 'dad24c3c6080fb4a8826a3a5565f483184c40e67' -or $old.Count -ne 1 -or $new.Count -ne 1 -or
    $stage.candidateSha256 -cne $new[0].sha256 -or $old[0].sha256 -notmatch '^[A-F0-9]{64}$') { throw 'Preuves du candidat ou de la cible invalides.' }
if($Action -eq 'Apply'){
    $durable=Get-Content -LiteralPath (Join-Path $EvidenceDirectory 'password-reconnect-backup-durable.json') -Raw | ConvertFrom-Json
    if($durable.computer -cne 'KVP-P0-CLIENT' -or $durable.path -cne (Join-Path $stage.guestDir 'original.dll') -or
        $durable.sha256 -cne $old[0].sha256 -or $durable.signature -cne 'Valid' -or $durable.signer -cne $stage.signer -or
        $durable.flush -cne 'completed'){throw 'Sauvegarde durable non confirmée.'}
}
$request=@{action=$Action;directory=$stage.guestDir;operation=$stage.operation;candidate=$stage.candidateSha256;original=$old[0].sha256;
    signer=$stage.signer;services=@($pre.services);serviceAcl=$pre.serviceAcl;files=@($pre.files)}
$name='password-reconnect-component-'+$Action.ToLowerInvariant()+'.json'
$path=Join-Path $EvidenceDirectory $name
if(Test-Path -LiteralPath $path){throw "Preuve déjà présente : $path"}
$guest=Join-Path $PSScriptRoot 'Invoke-P0Guest.ps1'
$result=& $guest -Role Client -EvidenceDirectory '.tmp/ssl-lead/receipts' -ArgumentList $request -ScriptBlock {
    param($request)
    $ErrorActionPreference='Stop'
    $dir=$request.directory; $target='C:\Program Files\Kermaria VPN\Client\service\Kermaria.Agent.dll'
    $serviceDir=Split-Path -Parent $target; $candidate=Join-Path $dir 'candidate.dll'; $backup=Join-Path $dir 'original.dll'
    $receipt=Join-Path $dir 'rollback-receipt.json'; $journal=Join-Path $dir 'transaction.jsonl'; $replacement=Join-Path $dir 'replacement.dll'
    $atomicBackup=Join-Path $dir 'atomic-original.dll'; $restoreTmp=Join-Path $dir 'restore.tmp'; $displaced=Join-Path $dir 'candidate-after-test.dll'
    function AssertDirectory {
        $d=Get-Item -LiteralPath $dir; $acl=Get-Acl -LiteralPath $dir
        if(-not $d.PSIsContainer -or ($d.Attributes -band [IO.FileAttributes]::ReparsePoint) -or -not $acl.AreAccessRulesProtected -or
            $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin @('S-1-5-18','S-1-5-32-544') -or
            @($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object {$_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin @('S-1-5-18','S-1-5-32-544') -and ($_.FileSystemRights -band [Security.AccessControl.FileSystemRights]'Write,Delete,DeleteSubdirectoriesAndFiles,ChangePermissions,TakeOwnership')}).Count){throw 'Staging non protégé.'}
        for($item=$d;$null -ne $item;$item=$item.Parent){if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Ancêtre de staging redirigé.'}}
    }
    function AssertFile([string]$path,[string]$hash) {
        $item=Get-Item -LiteralPath $path
        if($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or (Get-FileHash -LiteralPath $path).Hash -cne $hash){throw 'Empreinte ou type de fichier différent.'}
        $sig=Get-AuthenticodeSignature -LiteralPath $path
        if($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Thumbprint -cne $request.signer){throw 'Signature ou révocation non confirmée.'}
    }
    function Append([string]$step,[object]$detail) {
        AssertDirectory
        $bytes=[Text.UTF8Encoding]::new($false).GetBytes((@{utc=[DateTimeOffset]::UtcNow.ToString('o');step=$step;detail=$detail} | ConvertTo-Json -Depth 10 -Compress)+"`n")
        $mode=if(Test-Path -LiteralPath $journal){[IO.FileMode]::Append}else{[IO.FileMode]::CreateNew}
        $stream=[IO.FileStream]::new($journal,$mode,[IO.FileAccess]::Write,[IO.FileShare]::Read,4096,[IO.FileOptions]::WriteThrough)
        try{$stream.Write($bytes,0,$bytes.Length);$stream.Flush($true)}finally{$stream.Dispose()}
    }
    function AssertServices([bool]$requireRunning) {
        foreach($expected in $request.services){
            $actual=@(Get-CimInstance Win32_Service -Filter "Name='$($expected.name)'")
            if($actual.Count -ne 1 -or $actual[0].StartName -cne $expected.startName -or $actual[0].StartMode -cne $expected.startMode -or
                $actual[0].PathName -cne $expected.path -or ($requireRunning -and $actual[0].State -cne $expected.state)){throw "Configuration SCM divergente: $($expected.name)"}
            $sd=@(& sc.exe sdshow $expected.name);if($LASTEXITCODE -ne 0 -or (Compare-Object @($sd) @($expected.sddl))){throw "ACL SCM divergente: $($expected.name)"}
            $sid=@(& sc.exe qsidtype $expected.name);if($LASTEXITCODE -ne 0 -or (Compare-Object @($sid) @($expected.sidType))){throw "SID SCM divergent: $($expected.name)"}
        }
    }
    function AssertIdleSession {
        $id=[guid]'699625ba-fa19-4967-a855-582999631d22'
        $tap=@(Get-NetAdapter -IncludeHidden | Where-Object {[guid]$_.InterfaceGuid -eq $id})
        if($tap.Count -ne 1 -or $tap[0].Status -ne 'Disconnected' -or ($tap[0].MacAddress -replace '[-:]','') -cne '7E8D360DFFD7'){throw 'TAP pas au repos.'}
        if(-not ('P0SwapNativePipe' -as [type])){
            Add-Type -TypeDefinition @'
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class P0SwapNativePipe {
    [DllImport("kernel32.dll", SetLastError = true)] public static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint pid);
}
'@
        }
        $rights=[IO.Pipes.PipeAccessRights]'ReadData, WriteData, ReadAttributes, ReadExtendedAttributes, ReadPermissions, Synchronize'
        $pipe=[IO.Pipes.NamedPipeClientStream]::new('.','KermariaVpnClientControlV1',$rights,[IO.Pipes.PipeOptions]::Asynchronous,[Security.Principal.TokenImpersonationLevel]::Impersonation,[IO.HandleInheritability]::None)
        try{
            $pipe.Connect(10000);[uint32]$server=0;$s=Get-CimInstance Win32_Service -Filter "Name='KermariaVpnClientService'"
            if(-not [P0SwapNativePipe]::GetNamedPipeServerProcessId($pipe.SafePipeHandle,[ref]$server) -or $server -ne $s.ProcessId -or $s.State -cne 'Running' -or $s.StartName -cne 'LocalSystem'){throw 'Superviseur non confirmé.'}
            $reader=[IO.StreamReader]::new($pipe,[Text.UTF8Encoding]::new($false,$true),$false,4096,$true);$writer=[IO.StreamWriter]::new($pipe,[Text.UTF8Encoding]::new($false,$true),4096,$true)
            try{$challenge=$reader.ReadLineAsync();if(-not $challenge.Wait(4000) -or $challenge.Result -notmatch '^[A-Fa-f0-9]{64}$'){throw 'Défi absent.'};$writer.WriteLine((@{Version=1;Challenge=$challenge.Result;Operation='Status'}|ConvertTo-Json -Compress));$writer.Flush();$line=$reader.ReadLineAsync();if(-not $line.Wait(15000) -or $line.Result.Length -gt 131072){throw 'Réponse IPC absente.'};$response=$line.Result|ConvertFrom-Json;if($response.Version -ne 1 -or $response.Mode -cne 'ACTIVE_CANDIDATE' -or $response.Result -cne 'accepted' -or $response.State -notin @('Idle','Faulted') -or $response.Transport){throw 'Session active ou statut incertain.'}}finally{$reader.Dispose();$writer.Dispose()}
        }finally{$pipe.Dispose()}
    }
    function AssertOriginalInventory {
        $entries=@(Get-ChildItem -LiteralPath $serviceDir -Recurse -Force)
        if(@($entries | Where-Object {$_.Attributes -band [IO.FileAttributes]::ReparsePoint}).Count){throw 'Installation redirigée.'}
        $files=@($entries | Where-Object {-not $_.PSIsContainer})
        if($files.Count -ne @($request.files).Count){throw 'Inventaire installé divergent.'}
        foreach($expected in $request.files){
            if($expected.path -match '(^|/)\.\.?(/|$)' -or [IO.Path]::IsPathRooted($expected.path)){throw 'Chemin de preuve invalide.'}
            $path=Join-Path $serviceDir $expected.path
            if(-not(Test-Path -LiteralPath $path -PathType Leaf) -or (Get-FileHash -LiteralPath $path).Hash -cne $expected.sha256){throw 'Fichier installé divergent.'}
        }
    }
    function StopTunnel {
        $t=Get-Service -Name 'KermariaVpnClientTunnel'
        if($t.Status -eq 'Running'){Stop-Service -Name $t.Name -ErrorAction Stop;$t.WaitForStatus('Stopped',[TimeSpan]::FromSeconds(30))}
        elseif($t.Status -ne 'Stopped'){throw 'État du tunnel incertain.'}
    }
    function StartTunnel {
        $t=Get-Service -Name 'KermariaVpnClientTunnel'
        if($t.Status -eq 'Stopped'){Start-Service -Name $t.Name -ErrorAction Stop;$t.WaitForStatus('Running',[TimeSpan]::FromSeconds(30))}
        elseif($t.Status -ne 'Running'){throw 'Démarrage tunnel incertain.'}
        $s=Get-CimInstance Win32_Service -Filter "Name='KermariaVpnClientTunnel'"
        $proc=Get-Process -Id $s.ProcessId -ErrorAction Stop
        if($s.State -cne 'Running' -or $s.StartName -cne 'LocalSystem' -or $proc.Path -ine 'C:\Program Files\Kermaria VPN\Client\service\Kermaria.Agent.exe'){throw 'Processus tunnel non confirmé.'}
    }
    function RestoreOriginal {
        AssertDirectory; AssertFile $backup $request.original
        if(-not(Test-Path -LiteralPath $receipt -PathType Leaf)){throw 'Reçu de retour arrière absent.'}
        $saved=Get-Content -LiteralPath $receipt -Raw | ConvertFrom-Json
        if($saved.operation -cne $request.operation -or $saved.original -cne $request.original -or $saved.candidate -cne $request.candidate){throw 'Reçu de retour arrière divergent.'}
        Append 'restore_begin' @{}
        $current=(Get-FileHash -LiteralPath $target).Hash
        if($current -cne $request.original -and $current -cne $request.candidate){throw 'Fichier actif divergent ; restauration automatique refusée.'}
        if($current -ceq $request.candidate){
            StopTunnel
            AssertFile $target $request.candidate
            if((Test-Path -LiteralPath $restoreTmp) -or (Test-Path -LiteralPath $displaced)){throw 'Artefact de restauration existant ; revue requise.'}
            [IO.File]::Copy($backup,$restoreTmp,$false);AssertFile $restoreTmp $request.original
            Append 'restore_replace_intent' @{current=$current;restore=$request.original}
            [IO.File]::Replace($restoreTmp,$target,$displaced)
        }
        AssertFile $target $request.original
        if((Get-Acl -LiteralPath $target).Sddl -cne $saved.targetAcl){throw 'ACL originale non restaurée ; service maintenu arrêté.'}
        AssertOriginalInventory
        if((Get-Acl -LiteralPath $serviceDir).Sddl -cne $request.serviceAcl){throw 'ACL du répertoire modifiée ; service maintenu arrêté.'}
        Append 'original_files_verified' @{sha256=$request.original}
        $tunnel=Get-Service -Name 'KermariaVpnClientTunnel'
        if($tunnel.Status -eq 'Stopped'){
            $steps=@(Get-Content -LiteralPath $journal | ForEach-Object {($_ | ConvertFrom-Json).step})
            if($steps -notcontains 'stop_tunnel_intent'){throw 'Arrêt tunnel non attribuable à la transaction.'}
        }
        StartTunnel
        AssertServices $true
        Append 'restore_complete' @{sha256=$request.original;state='Running'}
    }
    AssertDirectory
    if(@(Get-CimInstance Win32_Process -Filter "Name LIKE 'TapReleaseProbe%'").Count){throw 'Sonde encore active.'}
    if($request.action -eq 'Backup'){
        AssertServices $true;AssertOriginalInventory;AssertFile $candidate $request.candidate;AssertFile $target $request.original
        if((Get-Acl -LiteralPath $serviceDir).Sddl -cne $request.serviceAcl){throw 'ACL du répertoire de service divergente.'}
        $streams=@(Get-Item -LiteralPath $target -Stream * | Where-Object {$_.Stream -notin @(':$DATA','$DATA')})
        if($streams.Count){throw 'Flux NTFS additionnels : sauvegarde automatique refusée.'}
        if((Test-Path -LiteralPath $backup) -or (Test-Path -LiteralPath $receipt) -or (Test-Path -LiteralPath $journal)){throw 'Sauvegarde ou journal déjà présents.'}
        $acl=(Get-Acl -LiteralPath $target).Sddl
        [IO.File]::Copy($target,$backup,$false)
        $durable=[IO.File]::Open($backup,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
        try{$durable.Flush($true)}finally{$durable.Dispose()}
        AssertFile $backup $request.original;AssertFile $target $request.original
        $saved=@{version=1;operation=$request.operation;original=$request.original;candidate=$request.candidate;target=$target;targetAcl=$acl}
        $bytes=[Text.UTF8Encoding]::new($false).GetBytes(($saved | ConvertTo-Json -Compress))
        $file=[IO.FileStream]::new($receipt,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None,4096,[IO.FileOptions]::WriteThrough)
        try{$file.Write($bytes,0,$bytes.Length);$file.Flush($true)}finally{$file.Dispose()}
        Append 'backup_verified' @{sha256=$request.original;candidate=$request.candidate}
        [pscustomobject]@{computer=$env:COMPUTERNAME;action='Backup';status='verified';original=$request.original;candidate=$request.candidate;backup=$backup;receipt=$receipt;journal=$journal}
        return
    }
    if($request.action -eq 'Restore'){
        RestoreOriginal
        [pscustomobject]@{computer=$env:COMPUTERNAME;action='Restore';status='verified';original=$request.original;backup=$backup;journal=$journal}
        return
    }
    if(-not(Test-Path -LiteralPath $receipt -PathType Leaf) -or -not(Test-Path -LiteralPath $journal -PathType Leaf)){throw 'Sauvegarde préalable absente.'}
    foreach($path in @($receipt,$journal)){if((Get-Item -LiteralPath $path).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Reçu ou journal redirigé.'}}
    $saved=Get-Content -LiteralPath $receipt -Raw | ConvertFrom-Json
    $steps=@(Get-Content -LiteralPath $journal | ForEach-Object {($_ | ConvertFrom-Json).step})
    if($saved.operation -cne $request.operation -or $saved.target -cne $target -or $saved.original -cne $request.original -or
        $saved.candidate -cne $request.candidate -or $saved.targetAcl -cne (Get-Acl -LiteralPath $target).Sddl -or
        $steps.Count -ne 1 -or $steps[0] -cne 'backup_verified'){throw 'Reçu ou journal de prévol divergent ; aucun rejeu.'}
    AssertServices $true;AssertOriginalInventory;AssertFile $backup $request.original;AssertFile $candidate $request.candidate;AssertFile $target $request.original;AssertIdleSession
    if((Get-Acl -LiteralPath $serviceDir).Sddl -cne $request.serviceAcl){throw 'ACL du répertoire de service divergente.'}
    if((Test-Path -LiteralPath $replacement) -or (Test-Path -LiteralPath $atomicBackup)){throw 'Transaction précédente ou incertaine.'}
    [IO.File]::Copy($candidate,$replacement,$false);AssertFile $replacement $request.candidate
    try{
        Append 'stop_tunnel_intent' @{}
        StopTunnel;Append 'tunnel_stopped' @{}
        AssertFile $target $request.original;AssertFile $backup $request.original
        $lock=[IO.File]::Open($target,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None);$lock.Dispose()
        Append 'replace_intent' @{original=$request.original;candidate=$request.candidate}
        [IO.File]::Replace($replacement,$target,$atomicBackup)
        AssertFile $atomicBackup $request.original;AssertFile $target $request.candidate
        $saved=Get-Content -LiteralPath $receipt -Raw | ConvertFrom-Json
        if((Get-Acl -LiteralPath $target).Sddl -cne $saved.targetAcl){throw 'ACL après substitution divergente.'}
        Append 'candidate_verified' @{sha256=$request.candidate}
        StartTunnel
        AssertServices $true
        Append 'candidate_running' @{sha256=$request.candidate;state='Running'}
        [pscustomobject]@{computer=$env:COMPUTERNAME;action='Apply';status='running';candidate=$request.candidate;backup=$backup;journal=$journal}
    }catch{
        $failure=$_
        try{RestoreOriginal}catch{throw "Échec application et retour arrière non confirmé : $($_.Exception.Message)"}
        throw $failure
    }
}
$result | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $path -Encoding utf8
$result | ConvertTo-Json -Depth 8
