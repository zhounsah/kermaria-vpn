#requires -Version 5.1
<#
.SYNOPSIS
  Read-only Hyper-V prerequisite check for Kermaria VPN phases 11/12.
.DESCRIPTION
  Run on the authorized KERMARIA-SRV-01 Hyper-V host. Does not contact guests,
  retrieve certificates or secrets, create checkpoints, start a VM or alter networking.
  A PASS here is only infrastructure readiness, never VPN qualification.
#>
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($env:COMPUTERNAME -ne 'KERMARIA-SRV-01') {
    throw 'Prévol Hyper-V réservé à KERMARIA-SRV-01 : aucune autre cible autorisée.'
}
$expected = @(
    [pscustomobject]@{
        name = 'KVP-MANAGED-CTRL-LAB'
        vmId = [guid]'0634154f-b832-42cd-8d81-d556349e5a4f'
    },
    [pscustomobject]@{
        name = 'KVP-SPEED8-CLIENT-20261110'
        vmId = [guid]'d65dce9c-1f70-4285-b57d-f2cbeb847b72'
    },
    [pscustomobject]@{
        name = 'KVP-SPEED8-SERVER-20261110'
        vmId = [guid]'f4a2b1ce-d6e3-46c1-9318-7079afdd1765'
    }
)
$reasons = [Collections.Generic.List[string]]::new()
$results = [Collections.Generic.List[object]]::new()

foreach ($item in $expected) {
    $issues = [Collections.Generic.List[string]]::new()
    $vm = @(Get-VM -Name $item.name -ErrorAction SilentlyContinue)
    if ($vm.Count -ne 1) {
        $issues.Add('vm_absente_ou_ambigue')
        $results.Add([pscustomobject]@{
            name = $item.name; expectedVmId = $item.vmId.ToString()
            actualVmId = $null; state = 'UNKNOWN'; checkpoints = 0
            switches = @(); issues = @($issues)
        })
        $reasons.Add($item.name + ': vm_absente_ou_ambigue')
        continue
    }
    $one = $vm[0]
    if ($one.VMId -ne $item.vmId) { $issues.Add('vm_id_non_conforme') }
    if ($one.State.ToString() -ne 'Running') { $issues.Add('vm_arretee') }
    $checkpoints = @(Get-VMSnapshot -VMName $item.name -ErrorAction SilentlyContinue)
    if ($checkpoints.Count -eq 0) { $issues.Add('point_de_reprise_absent') }

    $adapters = @(Get-VMNetworkAdapter -VMName $item.name -ErrorAction SilentlyContinue)
    if ($adapters.Count -eq 0) { $issues.Add('aucune_interface_virtuelle') }
    $switches = [Collections.Generic.List[object]]::new()
    foreach ($adapter in $adapters) {
        $switchType = 'NONE'
        if ([string]::IsNullOrWhiteSpace($adapter.SwitchName)) {
            $issues.Add('carte_non_raccordee')
        }
        else {
            $sw = Get-VMSwitch -Name $adapter.SwitchName -ErrorAction SilentlyContinue
            if ($null -ne $sw) { $switchType = $sw.SwitchType.ToString() }
            if ($switchType -notin @('Private','Internal')) {
                $issues.Add('commutateur_non_isole')
            }
        }
        $switches.Add([pscustomobject]@{
            adapter = $adapter.Name
            switchName = $adapter.SwitchName
            switchType = $switchType
        })
    }
    foreach ($issue in $issues) { $reasons.Add($item.name + ': ' + $issue) }
    $results.Add([pscustomobject]@{
        name = $item.name
        expectedVmId = $item.vmId.ToString()
        actualVmId = $one.VMId.ToString()
        state = $one.State.ToString()
        checkpoints = $checkpoints.Count
        switches = @($switches)
        issues = @($issues)
    })
}

$infraReady = @($results | Where-Object { $_.issues.Count -ne 0 }).Count -eq 0
# A present checkpoint does NOT prove that restoring it works.
# Certificates, CRLs, signed policies, live controller and service ownership
# need separate authorized guest-level evidence.
$summary = [ordered]@{
    schema = 'kermaria-s11-s12-native-prerequisites-v1'
    readOnly = $true
    host = $env:COMPUTERNAME
    checkedAtUtc = [DateTimeOffset]::UtcNow.ToString('o')
    phase10Suspended = $true
    infrastructurePrerequisitesPass = $infraReady
    restorationTested = $false
    guestAccessVerified = $false
    signedPolicyVerified = $false
    certificatesAndCrlVerified = $false
    nativeReadiness = 'NO_GO'
    nativeVpnQualified = $false
    machines = @($results)
    infrastructureIssues = @($reasons)
    remainingGates = @(
        'restauration_checkpoint_non_testee',
        'acces_invite_independant_non_verifie',
        'politique_signee_actuelle_non_verifiee',
        'certificats_et_CRL_non_verifies',
        'consentement_cible_et_retour_arriere_natif_non_etablis',
        'trafic_L3_AlwaysOn_multiprotocole_HA_non_prouve'
    )
}
$summary | ConvertTo-Json -Depth 8