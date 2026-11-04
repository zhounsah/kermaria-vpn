param(
    [Parameter(Mandatory)][string]$EvidenceJson,
    [Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9_-]{1,48}$')][string]$RunId
)
$ErrorActionPreference = 'Stop'
# Prépare uniquement des arguments ; ne crée jamais de PKI et ne contacte aucune VM.
$data = Get-Content -Raw -LiteralPath $EvidenceJson | ConvertFrom-Json
if ($data.mode -ne 'LAB_ONLY') { throw 'mode LAB_ONLY obligatoire' }
$clients = @($data.clients)
if ($clients.Count -ne 2) { throw 'Deux preuves PnP requises' }
$expected = @('40900de7-8bf6-434e-8575-e626c52ecd14','69cc8775-23ae-4651-90e7-1804cf8ad68b')
$macs = @()
for ($i = 0; $i -lt 2; $i++) {
    $client = $clients[$i]
    if ($client.vm_id -ne $expected[$i]) { throw 'VM ou ordre QUAL/C2 incorrect' }
    if ($client.pnp_instance_id -notmatch '^ROOT\\(KERMARIAVPNLAB|DEVGEN)\\' -or $client.hardware_id -ne 'ROOT\KERMARIAVPNLAB') { throw 'Instance PnP DATA_TRIAL requise' }
    if ($client.pnp_status -ne 'OK' -or $client.driver_status -ne 'Running') { throw 'Pilote et PnP non qualifiés' }
    if (-not $client.interface_guid -or -not $client.net_luid) { throw 'GUID interface et NetLuid requis' }
    if ($client.mac -notmatch '^([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}$') { throw 'MAC invalide' }
    $m = ($client.mac -replace '[:-]','').ToUpperInvariant()
    if ($m -eq '000000000000' -or $m.StartsWith('00155D') -or (([Convert]::ToInt32($m.Substring(0,2),16) -band 1) -ne 0)) { throw 'MAC nulle, multicast ou Hyper-V interdite' }
    if (-not (Test-Path -LiteralPath $client.proof_path -PathType Leaf)) { throw 'Fichier de preuve PnP absent' }
    if ($client.proof_sha256 -notmatch '^[A-Fa-f0-9]{64}$' -or (Get-FileHash -LiteralPath $client.proof_path -Algorithm SHA256).Hash -ne $client.proof_sha256) { throw 'Hash de preuve incorrect' }
    $macs += (($m -split '(..)' | Where-Object { $_ }) -join '-')
}
if ($macs[0] -eq $macs[1]) { throw 'MAC identiques interdites' }
$target = Join-Path $env:LOCALAPPDATA (Join-Path 'KermariaVPN\Phase10PolicySigning' $RunId)
if (Test-Path -LiteralPath $target) { throw 'RunId déjà utilisé' }
[pscustomobject]@{
    mode='LAB_ONLY'; result='PLAN_ONLY_NOT_GENERATED'; run_id=$RunId
    qualified_evidence_requires_human_review=$true
    generator='lab/interop/tests/Phase10-PolicySigning-LAB.ps1'
    arguments=@('-Action','Init','-RunId',$RunId,'-MacA',$macs[0],'-MacB',$macs[1],'-CrlPort','18080')
    output_directory=$target; client_order=@('QUAL','C2')
} | ConvertTo-Json -Depth 4
