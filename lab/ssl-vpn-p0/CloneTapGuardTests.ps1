#requires -Version 7.2
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'CloneTapGuards.ps1')
function MustRefuse([scriptblock]$test){try{& $test}catch{return};throw 'La garde TAP devait refuser la fixture.'}
$sid='A'*64
$valid=@{vmId=$script:CloneVmId;vmName='KVP-SSL-P0-CLIENT-CLONE';vmState='Running';nicCount=1;switchName='KVP-SSL-P0-TRANSPORT';
    switchId='36845542-86df-429a-bedf-792474872bfa';switchType='Private';foreignSwitchMembers=0;independentDisk=$true;hostSecureBoot=$true;hostTpm=$true;
    computer='KVP-P0-CLONE1';domain=$false;admin=$true;secureBoot=$true;tpmPresent=$true;tpmReady=$true;machineSidSha256=$sid;
    clientVersion='1.0.17';clientProductCode='{C8C9B14F-A6A1-4D19-BEF0-63910750AB6F}';clientReceiptVerified=$true;clientFileCountVerified=1118;
    openVpnProducts=0;openVpnServices=0;openVpnDriverPackages=0;tapDevices=0}
Assert-CloneTapIdentity $valid $true $sid
MustRefuse {Assert-CloneTapIdentity $valid $false $sid}
MustRefuse {Assert-CloneTapIdentity $valid $true $script:CloneSourceSidHash}
foreach($case in @(@('vmId','6ea7a841-899e-4635-be76-39f0795ee371'),@('machineSidSha256',$script:CloneSourceSidHash),
    @('switchType','External'),@('nicCount',2),@('tpmReady',$false),@('secureBoot',$false),@('domain',$true),
    @('clientVersion','1.0.16'),@('clientReceiptVerified',$false),@('clientFileCountVerified',1117),
    @('openVpnProducts',1),@('openVpnServices',1),@('openVpnDriverPackages',1),@('tapDevices',1),@('openVpnDriverPackages',$null))){
    $copy=$valid.Clone();$copy[$case[0]]=$case[1];MustRefuse {Assert-CloneTapIdentity $copy $true $sid}
}
$contract=@{featureParents=1;tapFeatures=1;tapVersion='9.27.0';vendorProductCode='{3B61DFBB-A40B-4468-8E9D-A44BED7EE492}';
    rollbackPropertyObserved=$true;disableRollback='yes';otherFeatureConditions=1;unresolvedActions=3}
$decision=Get-CloneTapContractDecision $contract
foreach($reason in @('vendor_rollback_disabled_or_unknown','other_feature_can_be_enabled','vendor_service_or_acl_actions_unresolved','native_rollback_not_proven')){
    if($reason -notin $decision.reasons){throw "Refus TAP manquant : $reason"}
}
if($decision.verdict -cne 'BLOCKED' -or $decision.transfer -cne 'NOT_RUN' -or $decision.install -cne 'NOT_RUN' -or $decision.vmAccess){throw 'Décision fixture incorrecte.'}
$unknown=$contract.Clone();$unknown.rollbackPropertyObserved=$false
if('vendor_rollback_disabled_or_unknown' -notin (Get-CloneTapContractDecision $unknown).reasons){throw 'Rollback inconnu accepté.'}
$clean=$contract.Clone();$clean.disableRollback='';$clean.otherFeatureConditions=0;$clean.unresolvedActions=0
if((Get-CloneTapContractDecision $clean).verdict -cne 'BLOCKED'){throw 'Contrat statique pris pour preuve native.'}
$root=(Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../..')).Path
$client=Join-Path $root 'Releases/Client/1.0.17/LAB_ONLY/run-fde2f19596cb4bb88cf61af5045e1cce/Kermaria-VPN-Client-1.0.17-win-x64-LAB_ONLY.msi'
if(Test-Path -LiteralPath $client -PathType Leaf){MustRefuse {Assert-CloneLabSignature $client $script:CloneTapHash '32BF9F103192726DAA416FEF348066E5F2D831CF' '(^|, )CN=OpenVPN'}}
'PASS fixtures TAP : confirmation, identité, client, patrimoine, rollback et fonctionnalités ; aucune VM'
