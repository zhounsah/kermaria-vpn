# Données fictives dérivées d'un relevé, sans accès réseau ou Hyper-V.
$ErrorActionPreference = 'Stop'
$validator = Join-Path $PSScriptRoot 'valider-plan-reseau-lab.ps1'
$fixture = Join-Path $PSScriptRoot 'plan-vm-recette-2026-11-01.json'
$temporary = Join-Path ([IO.Path]::GetTempPath()) ('kvp-plan-' + [guid]::NewGuid().ToString('N') + '.json')
function New-Plan { Get-Content -LiteralPath $fixture -Raw | ConvertFrom-Json }
function Assert-Rejected($plan, [string]$case) {
    $plan | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $temporary -Encoding UTF8
    $rejected = $false
    try { & $validator -Path $temporary | Out-Null } catch { $rejected = $true }
    if (-not $rejected) { throw "Cas non refusé : $case" }
}
try {
    $valid = & $validator -Path $fixture
    if ($valid.ProposedStructure -ne 'COHERENTE_DANS_LE_FICHIER' -or
        $valid.RuntimeIsolation -ne 'NON_DEMONTREE' -or
        $valid.VmCreationAuthorization -ne 'NON_ETABLIE' -or
        $valid.DriverInstallationAuthorization -ne 'NON_ETABLIE' -or
        $valid.InventoryObservedAt -ne '2026-11-01T05:57:35.7943020+01:00') {
        throw 'Le relevé cohérent ne doit pas être une preuve ou une autorisation.'
    }
    $plan = New-Plan; $plan.ProposedVms[1].Switches = @('vSwitch-KVP-P10-A'); Assert-Rejected $plan 'switch partagé'
    $plan = New-Plan; $plan.ProposedVms[0].ControlIp = '192.168.1.2/24'; Assert-Rejected $plan 'adresse hors lab'
    $plan = New-Plan; $plan.ProposedVms[0].ControlIp = '198.18.10.1/24'; Assert-Rejected $plan 'adresse dupliquée'
    $plan = New-Plan; $plan.ProposedVms[1].ControlIp = '198.18.10.3/24'; Assert-Rejected $plan 'sous-réseau partagé'
    $plan = New-Plan; $plan.ProposedVms[0].ControlIp = '198.18.10.255/24'; Assert-Rejected $plan 'diffusion'
    $plan = New-Plan; $plan.ProposedVms[0].ExistingVm = $true; Assert-Rejected $plan 'collision VM'
    $plan = New-Plan; $plan.ProposedVms[0].Cpu = $true; Assert-Rejected $plan 'ressource booléenne'
    $plan = New-Plan; $plan.ProposedSwitches[0].Existing = $true; Assert-Rejected $plan 'collision switch'
    $plan = New-Plan; $plan.ObservedAt = '2026-11-01T05:57:35'; Assert-Rejected $plan 'heure sans fuseau'
    'OK : structure proposée, refus des collisions, adresses et attaches incohérentes ; isolation non démontrée.'
} finally {
    if (Test-Path -LiteralPath $temporary) { Remove-Item -LiteralPath $temporary }
}
