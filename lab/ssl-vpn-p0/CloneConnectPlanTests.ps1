$ErrorActionPreference='Stop'
$script=Join-Path $PSScriptRoot 'CloneConnectPlan.ps1'
$result=(& $script -CandidateAddress '192.0.2.3')|ConvertFrom-Json
if($result.verdict -cne 'BLOCKED' -or $result.canConnect -ne $false -or $result.networkMutation -ne $false -or
   $result.journalCreated -ne $false -or $result.candidateIsNotReservation -ne $true -or $result.missing.Count -ne 4){throw 'Plan pris pour autorisation.'}
foreach($address in @('192.0.2.0','192.0.2.1','192.0.2.2','192.0.2.4','192.0.2.255','192.0.3.3','127.0.0.1','192.000.2.3')){
    try {& $script -CandidateAddress $address|Out-Null;throw 'Adresse invalide acceptée.'}
    catch {if($_.Exception.Message -eq 'Adresse invalide acceptée.'){throw}}
}
'PASS fixtures plan : format et adresses réservées refusés ; aucun raccordement ni journal fictif'
