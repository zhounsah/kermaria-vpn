[CmdletBinding(DefaultParameterSetName='Evidence')]
param(
    [Parameter(Mandatory, ParameterSetName='Evidence')][string]$EvidenceDirectory,
    [Parameter(Mandatory, ParameterSetName='Fixture')][switch]$SelfTest
)
$ErrorActionPreference='Stop'

# Read-only analysis of a recorded table export and guest preflight. This does
# not launch Windows Installer, change a VM or authorize a repair.
function Inspect-Contract($tables, $preflight) {
    $reasons=[Collections.Generic.List[string]]::new()
    if ($tables.sha256 -cne '07B0212D3E1E198C8046FDA37047FB17309910ECEC29A2FDAD9D091D6AE6FE64' -or
        $tables.sha256After -cne $tables.sha256 -or $tables.signature -cne 'Valid' -or
        $tables.signer -cne '77931DA59EA5084AA8538C084B816C2CBFEEA034') { $reasons.Add('msi_identity_unconfirmed') }
    if ($preflight.computer -cne 'KVP-P0-CLIENT' -or $preflight.referenceCount -ne 204 -or
        $preflight.actualCount -ne 204 -or @($preflight.mismatches).Count -ne 0 -or @($preflight.extra).Count -ne 0) {
        $reasons.Add('client_files_unconfirmed')
    }
    if ($preflight.receiptOperation -cne '414c87e6e16549b4944e2613d2a4248f' -or -not $preflight.receiptAclMatches) {
        $reasons.Add('rollback_receipt_unconfirmed')
    }
    $serviceStart=@($tables.selected.InstallExecuteSequence | Where-Object { $_.fields[0] -ceq 'StartServices' })
    if ($serviceStart.Count -ne 1 -or $serviceStart[0].fields[1] -cne 'NOT Installed AND KERMARIA_ENABLE_CLIENT_ACCESS = 1') {
        $reasons.Add('service_sequence_unrecognized')
    }
    if ('LockPermissions' -notin @($tables.tables) -and 'MsiLockPermissionsEx' -notin @($tables.tables)) {
        $reasons.Add('receipt_acl_restoration_not_established')
    }
    # A table export cannot prove the effect of replacing an equal-hash file,
    # rollback of a running installation, or preservation of live data.
    $reasons.Add('repair_and_rollback_preservation_not_proven')
    [pscustomobject]@{verdict='BLOCKED'; reasons=@($reasons); aclMatchesReceipt=[bool]$preflight.aclMatches;
        runningServicesMayBeStopped=$true; machineMutation=$false; repairAuthorizedByThisAnalysis=$false}
}

if ($SelfTest) {
    $sampleTables=[pscustomobject]@{sha256='07B0212D3E1E198C8046FDA37047FB17309910ECEC29A2FDAD9D091D6AE6FE64';
        sha256After='07B0212D3E1E198C8046FDA37047FB17309910ECEC29A2FDAD9D091D6AE6FE64'; signature='Valid';
        signer='77931DA59EA5084AA8538C084B816C2CBFEEA034'; tables=@('InstallExecuteSequence');
        selected=[pscustomobject]@{InstallExecuteSequence=@([pscustomobject]@{fields=@('StartServices','NOT Installed AND KERMARIA_ENABLE_CLIENT_ACCESS = 1','5900')})}}
    $samplePreflight=[pscustomobject]@{computer='KVP-P0-CLIENT';referenceCount=204;actualCount=204;mismatches=@();extra=@();
        receiptOperation='414c87e6e16549b4944e2613d2a4248f';receiptAclMatches=$true;aclMatches=$false}
    $valid=Inspect-Contract $sampleTables $samplePreflight
    if($valid.verdict -cne 'BLOCKED' -or 'receipt_acl_restoration_not_established' -notin $valid.reasons -or
       'repair_and_rollback_preservation_not_proven' -notin $valid.reasons -or $valid.repairAuthorizedByThisAnalysis){throw 'Fixture de refus échouée.'}
    $samplePreflight.actualCount=203
    $missing=Inspect-Contract $sampleTables $samplePreflight
    if('client_files_unconfirmed' -notin $missing.reasons){throw 'Fixture fichier manquant échouée.'}
    $sampleTables.sha256After='DIFFERENT'
    $badHash=Inspect-Contract $sampleTables $samplePreflight
    if('msi_identity_unconfirmed' -notin $badHash.reasons){throw 'Fixture hash modifié échouée.'}
    Write-Output 'PASS fixtures: refus par défaut, ACL non garantie, fichier absent et MSI divergent ; aucune mutation'
    return
}

$tables=Get-Content -LiteralPath (Join-Path $EvidenceDirectory 'msi-tables.json') -Raw | ConvertFrom-Json
$preflight=Get-Content -LiteralPath (Join-Path $EvidenceDirectory 'p0-preflight.json') -Raw | ConvertFrom-Json
Inspect-Contract $tables $preflight | ConvertTo-Json -Depth 6
