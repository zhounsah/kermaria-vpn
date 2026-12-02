[CmdletBinding()]
param([string]$CandidateAddress='192.0.2.3')
$ErrorActionPreference='Stop'

# This is a read-only plan, not an operator authorization or a connector.
# P0 may reserve the selected address only after a protected durable write.
# This plan never creates that reservation or enables a mutation.
$parsed=$null
if(-not [Net.IPAddress]::TryParse($CandidateAddress,[ref]$parsed) -or
   $parsed.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or
   $parsed.ToString() -cne $CandidateAddress){throw 'Adresse IPv4 canonique requise.'}
if($CandidateAddress -cne '192.0.2.3'){
    throw 'Seule la fixture transport P0 192.0.2.3 est prévue.'
}
[pscustomobject]@{
    verdict='BLOCKED'; mode='PLAN_ONLY'; canConnect=$false; networkMutation=$false; journalCreated=$false
    cloneGuid='371a79f4-724c-47d5-ba99-501df8ea3db9'; windowsName='KVP-P0-CLONE1'
    switchName='KVP-SSL-P0-TRANSPORT'; switchGuid='36845542-86df-429a-bedf-792474872bfa'
    candidateAddress=$CandidateAddress; prefix=24; gateway=$null; dns=@(); candidateIsNotReservation=$true
    missing=@('proof_of_generalization_and_tpm_dpapi_independence','protected_p0_lock_and_durable_reservation_not_created',
              'bounded_live_conflict_detection','durable_native_transaction_and_clone_only_rollback')
} | ConvertTo-Json -Depth 4
