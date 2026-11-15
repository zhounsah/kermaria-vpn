$ErrorActionPreference = 'Stop'
function Assert-True([bool]$Condition, [string]$Message) { if (-not $Condition) { throw $Message } }
$plan = & (Join-Path $PSScriptRoot 'Get-MigrationPlan.ps1')
Assert-True ($plan.version -ceq '1.0.0') 'Version mismatch'
Assert-True ($plan.scope -ceq 'PRODUCTION_TARGET_CANDIDATE' -and $plan.nativeRuntimeReady -eq $false -and $plan.sourceCommit -eq $null -and $plan.goReceiptsPresent -eq $false) 'Candidate or source status invalid'
foreach ($condition in @('dataAdmission','backupRestore','cloneNative','identity','portCoexistence','testedRollback','cutoverConfirmation')) { Assert-True ($condition -cin $plan.goConditions) "Missing GO condition: $condition" }
Assert-True ($plan.portPlan.status -ceq 'NO_GO' -and $plan.portPlan.port -eq 9443 -and $plan.portPlan.explicitUserChoice -eq $true -and $plan.portPlan.protectedExistingPort -eq 443 -and $plan.portPlan.globalHttpSysWrite -eq $false -and $plan.portPlan.automaticAlternatePort -eq $false) 'Explicit9443/protected443 plan invalid'
Assert-True ($plan.installationScenario.mode -ceq 'NEW_INSTALL_PRESERVED_STATE' -and $plan.installationScenario.postCleanupInventoryVerified -eq $false -and $plan.installationScenario.registeredLegacyMsiHandling -ceq 'DETECT_ONLY_NO_REMOVE_REPAIR_OR_REGISTRY_PURGE') 'Post-cleanup/legacy MSI plan invalid'
Assert-True ($plan.policyAdmission.mode -ceq 'ACTIVE_CANDIDATE' -and $plan.policyAdmission.labOnly -eq $false -and $plan.policyAdmission.receiptPresent -eq $false) 'Policy admission status invalid'
Assert-True (@($plan.services).Count -eq 3) 'Expected three roles'
Assert-True (@($plan.services | Where-Object { $_.startup -cne 'Manual' -or $_.mappingStatus -cne 'UNVERIFIED_INVENTORY_REQUIRED' }).Count -eq 0) 'Unsafe role plan'
Assert-True (@($plan.services.plannedName | Select-Object -Unique).Count -eq 3) 'Duplicate service name'
foreach ($requirement in @('qualified_9443_endpoint_and_443_preservation_receipt','verified_post_cleanup_absence_and_registered_msi_inventory','restorable_backup_receipt','independent_policy_authority_approved_lab_only_false','self_contained_dotnet','clean_commit_provenance')) {
    Assert-True ($requirement -cin $plan.requirements) "Missing prerequisite: $requirement"
}
foreach ($item in @('identities','policies','anti_replay_state','journal_keys','provider_data','configuration')) {
    Assert-True ($item -cin $plan.persistentData.includes) "Missing preserved data: $item"
}
$gate = Join-Path $PSScriptRoot 'Test-SourceGate.ps1'
$refused = $false
try { & $gate -ExpectedCommit ('0' * 40) } catch { $refused = $_.Exception.Message -match 'unexpected HEAD' }
Assert-True $refused 'Wrong commit must be refused'
$head = (& git -C (Join-Path $PSScriptRoot '../..') rev-parse HEAD).Trim()
$refused = $false
try { & $gate -ExpectedCommit $head } catch { $refused = $_.Exception.Message -match 'worktree must be entirely clean' }
$isDirty = @(& git -C (Join-Path $PSScriptRoot '../..') status --porcelain --untracked-files=all).Count -ne 0
Assert-True ($refused -eq $isDirty) 'Source cleanliness gate mismatch'
'PASS: production plan and fail-closed source gate; no package, installation, policy or network executed.'
