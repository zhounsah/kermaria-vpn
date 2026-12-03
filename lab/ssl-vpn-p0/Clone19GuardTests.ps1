#requires -Version 7.2
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'CloneGuards.ps1')
. (Join-Path $PSScriptRoot 'Clone19Guards.ps1')
function MustRefuse([scriptblock]$test,[string]$expected='') {
    try { & $test | Out-Null } catch { if($expected -and $_.Exception.Message -notlike "*$expected*"){throw}; return }
    throw 'Une garde devait refuser la fixture.'
}
$root=(Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../..')).Path
$release19=Join-Path $root 'Releases/Client/1.0.19/LAB_ONLY/run-2963690653924db082a4aad76623c2fb'
$release17=Join-Path $root 'Releases/Client/1.0.17/LAB_ONLY/run-fde2f19596cb4bb88cf61af5045e1cce'
$msi19=Join-Path $release19 'Kermaria-VPN-Client-1.0.19-win-x64-LAB_ONLY.msi'
$msi17=Join-Path $release17 'Kermaria-VPN-Client-1.0.17-win-x64-LAB_ONLY.msi'
$legacyHash=$script:CloneMsiHash
$checked=Assert-Clone19StrictMsi $msi19
if($checked.sha256 -cne $script:Clone19MsiHash -or $checked.signature -cne 'Valid'){throw 'Paquet 1.0.19 non confirmé.'}
$manifest=Read-Clone19Manifest (Join-Path $release19 'manifest.json')
if($manifest.product_version -cne '1.0.19' -or @($manifest.files).Count -ne 1118){throw 'Manifeste 1.0.19 incorrect.'}
MustRefuse {Assert-Clone19StrictMsi $msi17}
MustRefuse {Assert-CloneStrictMsi $msi19}
MustRefuse {Read-Clone19Manifest (Join-Path $release17 'manifest.json')}
MustRefuse {Read-CloneManifest (Join-Path $release19 'manifest.json')}
if($script:CloneMsiHash -cne $legacyHash -or $legacyHash -cne '2BB4F3E05B295023343C0E0EA2BB859778A8D9CC36BE26002679552BAF513CB6'){throw 'Identité 1.0.17 altérée.'}

$sid='A'*64
MustRefuse {Assert-CloneHumanGate $false $sid}
MustRefuse {Assert-CloneHumanGate $true $script:CloneSourceSidHash}
MustRefuse {Assert-CloneHumanGate $true 'unknown'}
Assert-CloneHumanGate $true $sid
$valid=@{vmId=$script:CloneVmId;vmName='KVP-SSL-P0-CLIENT-CLONE';vmState='Running';nicCount=1;switchName='KVP-SSL-P0-TRANSPORT';
 switchId='36845542-86df-429a-bedf-792474872bfa';switchType='Private';foreignSwitchMembers=0;independentDisk=$true;hostSecureBoot=$true;hostTpm=$true;
 computer='KVP-P0-CLONE1';domain=$false;admin=$true;secureBoot=$true;tpmPresent=$true;tpmReady=$true;machineSidSha256=$sid;
 productRegistryCount=0;productServicesCount=0;productFiles=$false;productData=$false}
Assert-CloneEvidence $valid $sid;Assert-CloneFreshProduct $valid
foreach($case in @(@('vmId','6ea7a841-899e-4635-be76-39f0795ee371'),@('nicCount',2),@('switchType','External'),
 @('switchId','00000000-0000-0000-0000-000000000000'),@('foreignSwitchMembers',1),@('independentDisk',$false),@('domain',$true),
 @('computer','KVP-P0-CLIENT'),@('hostSecureBoot',$false),@('secureBoot',$false),@('tpmPresent',$false),@('tpmReady',$false),
 @('machineSidSha256',$script:CloneSourceSidHash),@('admin',$false))) {
 $copy=$valid.Clone();$copy[$case[0]]=$case[1];MustRefuse {Assert-CloneEvidence $copy $sid}
}
foreach($field in @('productRegistryCount','productServicesCount','productFiles','productData')) {
 $copy=$valid.Clone();$copy[$field]=$null;MustRefuse {Assert-CloneFreshProduct $copy}
 $copy=$valid.Clone();$copy[$field]=if($field -like '*Count'){1}else{$true};MustRefuse {Assert-CloneFreshProduct $copy}
}

# Descriptor-only ACL fixtures: third-party read is refused as well as write.
$acl=[Security.AccessControl.DirectorySecurity]::new();$acl.SetAccessRuleProtection($true,$false)
$system=[Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($system,'FullControl','Allow'))
if(Test-Clone19ForeignAllow $acl){throw 'ACL fixture système refusée.'}
$world=[Security.Principal.SecurityIdentifier]::new('S-1-1-0')
$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($world,'Read','Allow'))
if(-not (Test-Clone19ForeignAllow $acl)){throw 'Lecture tierce des journaux acceptée.'}
MustRefuse {Test-Clone19ForeignAllow $null} 'ACL absente'

# Extract the exact pure family-status guard without running the native probe.
$tokens=$null;$errors=$null
$probePath=Join-Path $PSScriptRoot 'Clone19GuestProbe.ps1'
$ast=[Management.Automation.Language.Parser]::ParseFile($probePath,[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'Syntaxe de la sonde invalide.'}
$fn=$ast.Find({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Assert-Clone19MsiFamilyAbsent'},$true)
if($null -eq $fn){throw 'Garde de famille MSI absente.'}
. ([scriptblock]::Create($fn.Extent.Text))
Assert-Clone19MsiFamilyAbsent {259}
MustRefuse {Assert-Clone19MsiFamilyAbsent {0}} 'présent'
MustRefuse {Assert-Clone19MsiFamilyAbsent {5}} 'inconnu'
MustRefuse {Assert-Clone19MsiFamilyAbsent {$null}} 'ambigu'
MustRefuse {Assert-Clone19MsiFamilyAbsent {259;0}} 'ambigu'
MustRefuse {Assert-Clone19MsiFamilyAbsent {'259'}} 'ambigu'

# These sentinels must never reach a remote session, staging or logs on refusal.
function New-PSSession {throw 'REMOTE_CALL_FORBIDDEN'}
function Copy-Item {throw 'COPY_FORBIDDEN'}
function Start-Process {throw 'PROCESS_FORBIDDEN'}
$sentinel='fixture-secret-never-print-917b'
foreach($name in @('Clone19StageStrictMsi.ps1','Clone19InstallStrictMsi.ps1')) {
 $path=Join-Path $PSScriptRoot $name
 try { & $path -HumanIdentityConfirmed:$false -ExpectedSidSha256 $sid -Operation ('a'*32) -CredentialPath $sentinel; throw 'Confirmation absente acceptée.' }
 catch { if($_.Exception.Message -notmatch 'Confirmation humaine' -or $_.Exception.Message.Contains($sentinel)){throw} }
 try { & $path -HumanIdentityConfirmed -ExpectedSidSha256 $script:CloneSourceSidHash -Operation ('a'*32) -CredentialPath $sentinel; throw 'SID source accepté.' }
 catch { if($_.Exception.Message -notmatch 'SID clone distinct' -or $_.Exception.Message.Contains($sentinel)){throw} }
}
$guards=[IO.File]::ReadAllText((Join-Path $PSScriptRoot 'CloneGuards.ps1'))+"`n"+[IO.File]::ReadAllText((Join-Path $PSScriptRoot 'Clone19Guards.ps1'))
$request=@{humanConfirmed=$true;sid=$sid;scope='maintenance';operation=('a'*32);guestDir=('C:\Kermaria-Clone-Staging\'+('a'*32));file='Kermaria-VPN-Client-1.0.19-win-x64-LAB_ONLY.msi';files=@()}
MustRefuse {& (Join-Path $PSScriptRoot 'Clone19GuestInstall.ps1') -Request $request -Guards $guards -Probe "throw 'PROBE_FORBIDDEN'"} 'Paramètres invités'
# Even an otherwise valid guest request must reject existing product before
# reading or creating any staging path.
$request.scope='clone19_fresh'
$request.files=@(0..1117 | ForEach-Object { @{path=("fixture/{0}.dat" -f $_);sha256=('A'*64)} })
$presentProbe='param($Request) [pscustomobject]@{machineSidSha256=$Request.sid;computer="KVP-P0-CLONE1";domain=$false;admin=$true;secureBoot=$true;tpmPresent=$true;tpmReady=$true;productRegistryCount=1;productServicesCount=0;productFiles=$false;productData=$false}'
function Get-Item {throw 'STAGING_ACCESS_FORBIDDEN'}
MustRefuse {& (Join-Path $PSScriptRoot 'Clone19GuestInstall.ps1') -Request $request -Guards $guards -Probe $presentProbe} 'Patrimoine produit'
# New scripts must only journal fixed fields; no credential, password or token variables in log calls.
foreach($file in @('Clone19StageStrictMsi.ps1','Clone19InstallStrictMsi.ps1','Clone19GuestInstall.ps1')) {
 $content=[IO.File]::ReadAllText((Join-Path $PSScriptRoot $file))
 foreach($line in $content -split "`n") {
  if($line -match '(?i)\bAppend\s+[''"a-z]' -and $line -match '(?i)\$(?:credential|password|secret|token)(?:\b|\.)'){throw 'Donnée sensible dans un appel de journal.'}
 }
}
'PASS fixtures clone19: refus identité, patrimoine/maintenance, famille MSI, paquet croisé et absence de secret dans appels de journal; aucune VM ni staging'
