$ErrorActionPreference='Stop'
$manifest=Get-Content (Join-Path $PSScriptRoot 'pktmon-stop-trial2.json') -Raw|ConvertFrom-Json
$creds=@{'QUAL'=Import-Clixml (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPNDISQual.cred.xml');'C2'=Import-Clixml (Join-Path $env:LOCALAPPDATA 'KermariaVPN\KVPC2Disposable.cred.xml')}
$stage='F:\KVP-C2-PKTMON-TRIAL2-1351-STAGE'
$destination=Join-Path $PSScriptRoot 'captures'
if(Test-Path $destination){if(-not (Get-Item $destination).PSIsContainer){throw 'Local capture destination invalid'}}
else{[IO.Directory]::CreateDirectory($destination)|Out-Null}
$hostSession=New-PSSession -ComputerName 'KERMARIA-SRV-01.home.bzh'
try {
    Invoke-Command -Session $hostSession -ArgumentList $stage -ScriptBlock {
        param($stage)
        if(Test-Path $stage){if(-not (Get-Acl $stage).AreAccessRulesProtected){throw 'Capture transit ACL unprotected'};return}
        [IO.Directory]::CreateDirectory($stage)|Out-Null
        $acl=[Security.AccessControl.DirectorySecurity]::new()
        $acl.SetOwner([Security.Principal.WindowsIdentity]::GetCurrent().User)
        $acl.SetAccessRuleProtection($true,$false)
        $inherit=[Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
        foreach($sid in @([Security.Principal.WindowsIdentity]::GetCurrent().User,[Security.Principal.SecurityIdentifier]::new('S-1-5-18'))){$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl',$inherit,'None','Allow'))}
        Set-Acl -LiteralPath $stage -AclObject $acl
    }
    foreach($role in @('QUAL','C2')){
        $id=if($role -eq 'QUAL'){[guid]'40900de7-8bf6-434e-8575-e626c52ecd14'}else{[guid]'69cc8775-23ae-4651-90e7-1804cf8ad68b'}
        $guestBase='C:\LAB_ONLY\KVP-AGENT-p10c2-20261104-1351\logs'
        $files=@($manifest|Where-Object Role -eq $role|Select-Object -ExpandProperty Files)
        Invoke-Command -Session $hostSession -ArgumentList $id,$creds[$role],$guestBase,$stage,$files -ScriptBlock {
            param($id,$cred,$base,$stage,$files)
            $guestSession=New-PSSession -VMId $id -Credential $cred
            try {
                foreach($file in $files){
                    $source=Join-Path $base $file.Name
                    $guestHash=Invoke-Command -Session $guestSession -ArgumentList $source -ScriptBlock {param($path)(Get-FileHash $path -Algorithm SHA256).Hash}
                    if($guestHash -ne $file.SHA256){throw 'Guest capture hash mismatch'}
                    $hostPath=Join-Path $stage $file.Name
                    if(-not (Test-Path $hostPath)){Copy-Item -LiteralPath $source -Destination $hostPath -FromSession $guestSession -ErrorAction Stop}
                    if((Get-FileHash (Join-Path $stage $file.Name) -Algorithm SHA256).Hash -ne $file.SHA256){throw 'Host capture hash mismatch'}
                }
            } finally {Remove-PSSession $guestSession}
        }
        foreach($file in $files){
            Copy-Item -LiteralPath ([IO.Path]::Combine($stage,$file.Name)) -Destination (Join-Path $destination $file.Name) -FromSession $hostSession -ErrorAction Stop
            if((Get-FileHash (Join-Path $destination $file.Name) -Algorithm SHA256).Hash -ne $file.SHA256){throw 'Local capture hash mismatch'}
        }
    }
    [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');Destination=$destination;Files=@(Get-ChildItem $destination -File|ForEach-Object{[pscustomobject]@{Name=$_.Name;Bytes=$_.Length;SHA256=(Get-FileHash $_.FullName -Algorithm SHA256).Hash}})}|ConvertTo-Json -Depth 5|Set-Content -LiteralPath (Join-Path $PSScriptRoot 'capture-collection-trial2.json') -Encoding utf8
} finally {Remove-PSSession $hostSession}
Get-Content (Join-Path $PSScriptRoot 'capture-collection-trial2.json') -Raw
