# Load-only guards for a future TAP-only path. No VM, staging or installation.
. (Join-Path $PSScriptRoot 'CloneGuards.ps1')

function Assert-CloneTapIdentity($Evidence,[bool]$HumanConfirmed,[string]$ExpectedSidHash) {
    Assert-CloneHumanGate $HumanConfirmed $ExpectedSidHash
    Assert-CloneEvidence $Evidence $ExpectedSidHash
    if($Evidence.clientVersion -cne '1.0.17' -or
       $Evidence.clientProductCode -cne '{C8C9B14F-A6A1-4D19-BEF0-63910750AB6F}' -or
       $Evidence.clientReceiptVerified -ne $true -or $Evidence.clientFileCountVerified -ne 1118 -or
       $Evidence.openVpnProducts -ne 0 -or $Evidence.openVpnServices -ne 0 -or
       $Evidence.openVpnDriverPackages -ne 0 -or $Evidence.tapDevices -ne 0){
        throw 'Client MSI ou absence de patrimoine OpenVPN/TAP non confirmés.'
    }
}

function Get-CloneTapContractDecision($Contract) {
    $reasons=[Collections.Generic.List[string]]::new()
    if($null -eq $Contract -or $Contract.featureParents -ne 1 -or $Contract.tapFeatures -ne 1 -or
       $Contract.tapVersion -cne '9.27.0' -or $Contract.vendorProductCode -cne '{3B61DFBB-A40B-4468-8E9D-A44BED7EE492}'){
        $reasons.Add('vendor_feature_contract_unconfirmed')
    }
    # DISABLEROLLBACK is an MSI property: a nonempty value is not a proof of
    # transactional recovery, including values such as "0" or "yes".
    if($null -eq $Contract -or -not $Contract.rollbackPropertyObserved -or $Contract.disableRollback -cne ''){
        $reasons.Add('vendor_rollback_disabled_or_unknown')
    }
    if($null -eq $Contract -or $Contract.otherFeatureConditions -ne 0){$reasons.Add('other_feature_can_be_enabled')}
    if($null -eq $Contract -or $Contract.unresolvedActions -ne 0){$reasons.Add('vendor_service_or_acl_actions_unresolved')}
    # This local inspection cannot establish Windows Installer's effective
    # machine policy or a recovery of pre-existing device/service state.
    $reasons.Add('native_rollback_not_proven')
    [pscustomobject]@{verdict='BLOCKED';reasons=@($reasons);transfer='NOT_RUN';install='NOT_RUN';vmAccess=$false}
}
