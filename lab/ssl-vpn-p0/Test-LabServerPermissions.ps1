[CmdletBinding(DefaultParameterSetName='Inspect')]
param(
    [Parameter(Mandatory,ParameterSetName='Inspect')][string]$Msi,
    [Parameter(Mandatory,ParameterSetName='Inspect')][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$ExpectedSha256,
    [Parameter(Mandatory,ParameterSetName='Inspect')][ValidatePattern('^[A-Fa-f0-9]{40}$')][string]$ExpectedSignerThumbprint,
    [Parameter(Mandatory,ParameterSetName='Library')][switch]$Library
)
$ErrorActionPreference='Stop'

function Assert-LabServerPermissionsRows {
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Tables)
    $locks=@($Tables.Locks);$directories=@($Tables.Directories);$folders=@($Tables.Folders)
    $components=@($Tables.Components);$features=@($Tables.Features);$actions=@($Tables.Actions)
    if($locks.Count -ne 1 -or $directories.Count -ne 1 -or $folders.Count -ne 1 -or
       $components.Count -ne 1 -or $features.Count -ne 1){throw 'Permission row count invalid.'}
    $l=$locks[0];$d=$directories[0];$f=$folders[0];$c=$components[0];$feature=$features[0]
    if($l.Id -cne 'pme2Q2bYAYZwpVtudqOa5X1GMCs1zU' -or $l.LockObject -cne 'SERVERFOLDER' -or
       $l.TargetTable -cne 'CreateFolder' -or $l.Condition -cne '' -or
       $l.Sddl -cne 'D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)') {throw 'Permission row differs.'}
    if($d.Directory -cne 'SERVERFOLDER' -or $d.Parent -cne 'SERVERPRODUCTFOLDER' -or $d.DefaultDir -cne 'Server' -or
       $f.Directory -cne $l.LockObject -or $f.Component -cne 'ServerRootSecurity' -or
       $c.Component -cne $f.Component -or $c.Guid -cne '{A8980BB0-614A-4CBC-8C06-B8710F6025F2}' -or
       $c.Directory -cne $d.Directory -or $c.Attributes -cne '256' -or $c.Condition -cne '' -or $c.KeyPath -cne '' -or
       $feature.Feature -cne 'Main' -or $feature.Component -cne $c.Component){throw 'Permission foreign key or feature link differs.'}
    $sequence=@{}
    foreach($action in $actions){
        if($action.Action -notin @('InstallInitialize','CreateFolders','InstallFinalize') -or
           $sequence.ContainsKey($action.Action) -or $action.Condition -cne '' -or $action.Sequence -notmatch '^[1-9][0-9]*$'){
            throw 'CreateFolders sequence invalid.'
        }
        $sequence[$action.Action]=[int]$action.Sequence
    }
    if($sequence.Count -ne 3 -or $sequence.InstallInitialize -ge $sequence.CreateFolders -or
       $sequence.CreateFolders -ge $sequence.InstallFinalize){throw 'CreateFolders sequence invalid.'}
    $descriptor=[Security.AccessControl.RawSecurityDescriptor]::new($l.Sddl)
    if(($descriptor.ControlFlags -band [Security.AccessControl.ControlFlags]::DiscretionaryAclProtected) -eq 0 -or
       $descriptor.DiscretionaryAcl.Count -ne 3){throw 'Permission descriptor invalid.'}
}

function Read-LabServerMsiRows {
    param($Database,[string]$Query,[string[]]$Columns)
    $view=$Database.OpenView($Query)
    try{
        [void]$view.Execute()
        while($record=$view.Fetch()){
            try{
                $row=[ordered]@{}
                for($i=0;$i -lt $Columns.Count;$i++){$row[$Columns[$i]]=$record.StringData($i+1)}
                [pscustomobject]$row
            }finally{if([Runtime.InteropServices.Marshal]::IsComObject($record)){[void][Runtime.InteropServices.Marshal]::ReleaseComObject($record)}}
        }
    }finally{
        [void]$view.Close()
        if([Runtime.InteropServices.Marshal]::IsComObject($view)){[void][Runtime.InteropServices.Marshal]::ReleaseComObject($view)}
    }
}

if($Library){return}
if(-not [IO.Path]::IsPathFullyQualified($Msi) -or $Msi.StartsWith('\\')){throw 'Explicit local MSI path required.'}
$item=Get-Item -LiteralPath $Msi -Force
if($item.PSIsContainer -or $item.Extension -ine '.msi'){throw 'MSI file required.'}
$current=$item
while($null -ne $current){
    if($current.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Redirected MSI path refused.'}
    $current=if($current.PSIsContainer){$current.Parent}else{$current.Directory}
}
$lease=[IO.File]::Open($item.FullName,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
$installer=$null;$database=$null
try{
    $hash=(Get-FileHash -InputStream $lease -Algorithm SHA256).Hash
    if($hash -cne $ExpectedSha256.ToUpperInvariant()){throw 'MSI hash mismatch.'}
    $signature=Get-AuthenticodeSignature -LiteralPath $item.FullName
    if($signature.Status -ne 'Valid' -or $null -eq $signature.SignerCertificate -or
       $signature.SignerCertificate.Thumbprint -cne $ExpectedSignerThumbprint.ToUpperInvariant()){throw 'MSI signature or signer mismatch.'}
    $installer=New-Object -ComObject WindowsInstaller.Installer
    $database=$installer.OpenDatabase($item.FullName,0) # MSIDBOPEN_READONLY
    $tables=@{
        Locks=@(Read-LabServerMsiRows $database 'SELECT `MsiLockPermissionsEx`,`LockObject`,`Table`,`SDDLText`,`Condition` FROM `MsiLockPermissionsEx`' @('Id','LockObject','TargetTable','Sddl','Condition'))
        Directories=@(Read-LabServerMsiRows $database "SELECT ``Directory``,``Directory_Parent``,``DefaultDir`` FROM ``Directory`` WHERE ``Directory`` = 'SERVERFOLDER'" @('Directory','Parent','DefaultDir'))
        Folders=@(Read-LabServerMsiRows $database "SELECT ``Directory_``,``Component_`` FROM ``CreateFolder`` WHERE ``Directory_`` = 'SERVERFOLDER'" @('Directory','Component'))
        Components=@(Read-LabServerMsiRows $database "SELECT ``Component``,``ComponentId``,``Directory_``,``Attributes``,``Condition``,``KeyPath`` FROM ``Component`` WHERE ``Component`` = 'ServerRootSecurity'" @('Component','Guid','Directory','Attributes','Condition','KeyPath'))
        Features=@(Read-LabServerMsiRows $database "SELECT ``Feature_``,``Component_`` FROM ``FeatureComponents`` WHERE ``Component_`` = 'ServerRootSecurity'" @('Feature','Component'))
        Actions=@(Read-LabServerMsiRows $database "SELECT ``Action``,``Condition``,``Sequence`` FROM ``InstallExecuteSequence`` WHERE ``Action`` = 'InstallInitialize' OR ``Action`` = 'CreateFolders' OR ``Action`` = 'InstallFinalize'" @('Action','Condition','Sequence'))
    }
    Assert-LabServerPermissionsRows $tables
    $lease.Position=0
    if((Get-FileHash -InputStream $lease -Algorithm SHA256).Hash -cne $hash){throw 'MSI changed during inspection.'}
    [ordered]@{schema='kermaria-ssl-server-permissions-table-v1';file=$item.Name;sha256=$hash;
        signature=$signature.Status.ToString();signerThumbprint=$signature.SignerCertificate.Thumbprint;
        access='MSIDBOPEN_READONLY';tables=$tables;verdict='PASS';nativeAclObserved=$false} | ConvertTo-Json -Depth 8
}finally{
    if($null -ne $database -and [Runtime.InteropServices.Marshal]::IsComObject($database)){[void][Runtime.InteropServices.Marshal]::ReleaseComObject($database)}
    if($null -ne $installer -and [Runtime.InteropServices.Marshal]::IsComObject($installer)){[void][Runtime.InteropServices.Marshal]::ReleaseComObject($installer)}
    $lease.Dispose()
}
