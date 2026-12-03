$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'Test-LabServerPermissions.ps1') -Library
function MustRefuse([scriptblock]$Action){$refused=$false;try{& $Action}catch{$refused=$true};if(-not $refused){throw 'Expected fixture refusal did not occur.'}}
$fixture=@{
 Locks=@(@{Id='pme2Q2bYAYZwpVtudqOa5X1GMCs1zU';LockObject='SERVERFOLDER';TargetTable='CreateFolder';Sddl='D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)';Condition=''})
 Directories=@(@{Directory='SERVERFOLDER';Parent='SERVERPRODUCTFOLDER';DefaultDir='Server'})
 Folders=@(@{Directory='SERVERFOLDER';Component='ServerRootSecurity'})
 Components=@(@{Component='ServerRootSecurity';Guid='{A8980BB0-614A-4CBC-8C06-B8710F6025F2}';Directory='SERVERFOLDER';Attributes='256';Condition='';KeyPath=''})
 Features=@(@{Feature='Main';Component='ServerRootSecurity'})
 Actions=@(@{Action='InstallInitialize';Condition='';Sequence='1500'},@{Action='CreateFolders';Condition='';Sequence='3700'},@{Action='InstallFinalize';Condition='';Sequence='6600'})
}
function CopyFixture {return (ConvertTo-Json -InputObject $fixture -Depth 8 -Compress | ConvertFrom-Json -AsHashtable)}
Assert-LabServerPermissionsRows $fixture
$bad=CopyFixture;$bad.Locks[0].LockObject='unknown';MustRefuse {Assert-LabServerPermissionsRows $bad}
$bad=CopyFixture;$bad.Locks[0].TargetTable='SERVERFOLDER';MustRefuse {Assert-LabServerPermissionsRows $bad}
$bad=CopyFixture;$bad.Locks[0].Sddl='D:P(A;OICI;FA;;;WD)';MustRefuse {Assert-LabServerPermissionsRows $bad}
$bad=CopyFixture;$bad.Locks[0].Condition='Installed';MustRefuse {Assert-LabServerPermissionsRows $bad}
$bad=CopyFixture;$bad.Locks+=@($bad.Locks[0]);MustRefuse {Assert-LabServerPermissionsRows $bad}
$bad=CopyFixture;$bad.Folders=@();MustRefuse {Assert-LabServerPermissionsRows $bad}
$bad=CopyFixture;$bad.Folders[0].Component='wrong';MustRefuse {Assert-LabServerPermissionsRows $bad}
$bad=CopyFixture;$bad.Directories[0].Parent='foreign';MustRefuse {Assert-LabServerPermissionsRows $bad}
$bad=CopyFixture;$bad.Components[0].Guid='{00000000-0000-0000-0000-000000000000}';MustRefuse {Assert-LabServerPermissionsRows $bad}
$bad=CopyFixture;$bad.Features=@();MustRefuse {Assert-LabServerPermissionsRows $bad}
$bad=CopyFixture;$bad.Actions[1].Condition='NOT Installed';MustRefuse {Assert-LabServerPermissionsRows $bad}
$bad=CopyFixture;$bad.Actions[1].Sequence='7000';MustRefuse {Assert-LabServerPermissionsRows $bad}
'PASS permissions table fixture and 12 targeted refusals; no MSI or ACL mutation'
