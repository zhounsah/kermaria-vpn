#requires -Version 7.2
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'CloneGuards.ps1')
function MustRefuse([scriptblock]$test){try{& $test}catch{return};throw 'Une garde devait refuser la fixture.'}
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
foreach($case in @(@('vmId','6ea7a841-899e-4635-be76-39f0795ee371'),@('nicCount',0),@('nicCount',2),@('switchType','External'),
    @('switchId','00000000-0000-0000-0000-000000000000'),@('foreignSwitchMembers',1),@('independentDisk',$false),@('domain',$true),
    @('computer','KVP-P0-CLIENT'),@('hostSecureBoot',$false),@('secureBoot',$false),@('tpmPresent',$false),@('tpmReady',$false),
    @('machineSidSha256',$script:CloneSourceSidHash),@('admin',$false))){
    $copy=$valid.Clone();$copy[$case[0]]=$case[1];MustRefuse {Assert-CloneEvidence $copy $sid}
}
foreach($field in @('productRegistryCount','productServicesCount','productFiles','productData')){$copy=$valid.Clone();$copy[$field]=$null;MustRefuse {Assert-CloneFreshProduct $copy}}
function New-PSSession {throw 'Une session distante ne doit jamais être ouverte par ces fixtures.'}
foreach($script in @('CloneStageStrictMsi.ps1','CloneInstallStrictMsi.ps1')){
    $path=Join-Path $PSScriptRoot $script
    try {& $path -HumanIdentityConfirmed:$false -ExpectedSidSha256 $sid -Operation ('a'*32) -CredentialPath 'C:\absent.cred.xml';throw 'Confirmation absente acceptée.'}
    catch {if($_.Exception.Message -notmatch 'Confirmation humaine'){throw}}
    try {& $path -HumanIdentityConfirmed -ExpectedSidSha256 $script:CloneSourceSidHash -Operation ('a'*32) -CredentialPath 'C:\absent.cred.xml';throw 'SID source accepté.'}
    catch {if($_.Exception.Message -notmatch 'SID clone distinct'){throw}}
}
$old=Join-Path (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../..')).Path 'Releases/Client/1.0.17/LAB_ONLY/run-a7e0ee26d37b4a1289c5d7469d80b9d9/Kermaria-VPN-Client-1.0.17-win-x64-LAB_ONLY.msi'
if(Test-Path -LiteralPath $old -PathType Leaf){MustRefuse {Assert-CloneStrictMsi $old}}
'PASS fixtures : confirmation humaine, SID, GUID, switch, intégrité, sécurité et patrimoine ; aucune VM'
