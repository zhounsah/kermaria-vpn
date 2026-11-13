/* LAB_ONLY; no active control or data path. */
#include "kvp_file_binding_lab.h"
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE && defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
#include "kvp_session_state_lab.h"
#endif
VOID KvpFileBindingInitialize(KVP_FILE_BINDING_LAB *binding,
    KVP_INSTANCE_REGISTRY_LAB *registry)
{
    NdisZeroMemory(binding, sizeof(*binding));
    NdisAllocateSpinLock(&binding->lock);
    ExInitializeRundownProtection(&binding->operations);
    binding->registry = registry;
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
    binding->candidate_claimant = binding;
#endif
}
VOID KvpFileBindingDestroy(KVP_FILE_BINDING_LAB *binding)
{
    NdisFreeSpinLock(&binding->lock);
}
BOOLEAN KvpFileBindingBeginControl(KVP_FILE_BINDING_LAB *binding)
{
    BOOLEAN admitted;
    if (!binding) return FALSE;
    NdisAcquireSpinLock(&binding->lock);
    admitted = (BOOLEAN)(!binding->closed && ExAcquireRundownProtection(&binding->operations));
    NdisReleaseSpinLock(&binding->lock);
    return admitted;
}
VOID KvpFileBindingEndControl(KVP_FILE_BINDING_LAB *binding)
{
    ExReleaseRundownProtection(&binding->operations);
}
NDIS_STATUS KvpFileBindingBind(KVP_FILE_BINDING_LAB *binding,
    ULONG64 luid, ULONG64 generation)
{
    NDIS_STATUS status;
    int undo = 0;
    if (!binding || !binding->registry || !luid || !generation) return NDIS_STATUS_INVALID_DATA;
    NdisAcquireSpinLock(&binding->lock);
    if (binding->closed || binding->attempted || !ExAcquireRundownProtection(&binding->operations)) {
        NdisReleaseSpinLock(&binding->lock);
        return NDIS_STATUS_NOT_ACCEPTED;
    }
    binding->attempted = 1;
    NdisReleaseSpinLock(&binding->lock);
    status = KvpInstanceClaim(binding->registry, luid, generation, binding);
    NdisAcquireSpinLock(&binding->lock);
    if (status == NDIS_STATUS_SUCCESS) {
        if (binding->closed) { undo = 1; status = NDIS_STATUS_NOT_ACCEPTED; }
        else { binding->luid = luid; binding->generation = generation; binding->bound = 1; }
    }
    NdisReleaseSpinLock(&binding->lock);
    if (undo) KvpInstanceReleaseClaim(binding->registry, luid, generation, binding);
    ExReleaseRundownProtection(&binding->operations);
    return status;
}
KVP_INSTANCE_ENTRY_LAB *KvpFileBindingAcquire(KVP_FILE_BINDING_LAB *binding)
{
    ULONG64 luid, generation;
    KVP_INSTANCE_ENTRY_LAB *entry;
    if (!binding) return NULL;
    NdisAcquireSpinLock(&binding->lock);
    if (binding->closed || !binding->bound || !ExAcquireRundownProtection(&binding->operations)) {
        NdisReleaseSpinLock(&binding->lock);
        return NULL;
    }
    luid = binding->luid; generation = binding->generation;
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
    /* Transfer and lookup share this lock; never observe a token half-switch. */
    if (binding->candidate_claim_transferred)
        entry = KvpInstanceAcquireClaimGeneration(binding->registry, luid, generation,
            binding->candidate_claimant, binding->candidate_claim_generation);
    else
        entry = KvpInstanceAcquireClaim(binding->registry, luid, generation, binding->candidate_claimant);
    NdisReleaseSpinLock(&binding->lock);
#else
    NdisReleaseSpinLock(&binding->lock);
    entry = KvpInstanceAcquireClaim(binding->registry, luid, generation, binding);
#endif
    if (!entry) ExReleaseRundownProtection(&binding->operations);
    return entry;
}
VOID KvpFileBindingRelease(KVP_FILE_BINDING_LAB *binding, KVP_INSTANCE_ENTRY_LAB *entry)
{
    KvpInstanceRelease(entry);
    ExReleaseRundownProtection(&binding->operations);
}
NDIS_STATUS KvpFileBindingStop(KVP_FILE_BINDING_LAB *binding)
{
    if (!binding) return NDIS_STATUS_INVALID_DATA;
    NdisAcquireSpinLock(&binding->lock);
    if (binding->closed) { NdisReleaseSpinLock(&binding->lock); return NDIS_STATUS_NOT_ACCEPTED; }
    binding->closed = 1;
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE && defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
    KvpDataCandidateCloseBindingTrialLocked(binding);
#endif
    NdisReleaseSpinLock(&binding->lock);
    ExWaitForRundownProtectionRelease(&binding->operations);
    NdisAcquireSpinLock(&binding->lock);
    binding->operations_drained = 1;
    NdisReleaseSpinLock(&binding->lock);
    return NDIS_STATUS_SUCCESS;
}
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
NDIS_STATUS KvpFileBindingTransferActiveCandidate(KVP_FILE_BINDING_LAB *binding,
    PVOID expected_session, PVOID new_owner, ULONG64 *claim_generation)
{
    NDIS_STATUS status = NDIS_STATUS_NOT_ACCEPTED;
    ULONG64 generation = 0;
    if (!binding || !expected_session || !new_owner || !claim_generation || new_owner == binding)
        return NDIS_STATUS_INVALID_DATA;
    *claim_generation = 0;
    NdisAcquireSpinLock(&binding->lock);
    if (!binding->closed && binding->bound && !binding->candidate_claim_transferred &&
        binding->candidate_claimant == binding) {
        status = KvpInstanceTransferActiveClaim(binding->registry, binding->luid, binding->generation,
            binding, new_owner, expected_session, &generation);
        if (status == NDIS_STATUS_SUCCESS) {
            binding->candidate_claimant = new_owner;
            binding->candidate_claim_generation = generation;
            binding->candidate_claim_transferred = 1;
            *claim_generation = generation;
        }
    }
    NdisReleaseSpinLock(&binding->lock);
    return status;
}
NDIS_STATUS KvpFileBindingCaptureCandidate(KVP_FILE_BINDING_LAB *binding,
    KVP_INSTANCE_ENTRY_LAB **entry, int *retired)
{
    ULONG64 luid, generation;
    int bound;
    if (!binding || !entry || !retired || KeGetCurrentIrql() != PASSIVE_LEVEL)
        return NDIS_STATUS_INVALID_DATA;
    *entry = NULL; *retired = 0;
    NdisAcquireSpinLock(&binding->lock);
    bound = binding->bound; luid = binding->luid; generation = binding->generation;
    if (!bound) { NdisReleaseSpinLock(&binding->lock); return NDIS_STATUS_SUCCESS; }
    {
        NDIS_STATUS status = KvpInstanceAcquireClaimForDrain(binding->registry, luid, generation,
            binding->candidate_claimant, entry, retired);
        if (status == NDIS_STATUS_SUCCESS && *entry && binding->candidate_claim_transferred) {
            int matches;
            NdisAcquireSpinLock(&binding->registry->lock);
            matches = ((*entry)->claimant == binding->candidate_claimant &&
                (*entry)->candidate_claim_generation == binding->candidate_claim_generation);
            NdisReleaseSpinLock(&binding->registry->lock);
            if (!matches) {
                KvpInstanceRelease(*entry); *entry = NULL; *retired = 0;
                status = NDIS_STATUS_NOT_ACCEPTED;
            }
        }
        NdisReleaseSpinLock(&binding->lock);
        return status;
    }
}
NDIS_STATUS KvpFileBindingStopCandidate(KVP_FILE_BINDING_LAB *binding,
    KVP_INSTANCE_ENTRY_LAB **entry, int *retired)
{
    NDIS_STATUS status;
    if (!binding || !entry || !retired || KeGetCurrentIrql() != PASSIVE_LEVEL)
        return NDIS_STATUS_INVALID_DATA;
    *entry = NULL; *retired = 0;
    NdisAcquireSpinLock(&binding->lock);
    if (binding->closed) { NdisReleaseSpinLock(&binding->lock); return NDIS_STATUS_NOT_ACCEPTED; }
    /* Prevent a concurrent BIND from publishing a claim after our snapshot. */
    binding->closed = 1;
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
    /* Close the exact publication/link BEFORE waiting on already admitted
     * file operations. Independent RX workers do not hold that rundown. */
    KvpDataCandidateCloseBindingTrialLocked(binding);
#endif
    NdisReleaseSpinLock(&binding->lock);
    status = KvpFileBindingCaptureCandidate(binding, entry, retired);
    ExWaitForRundownProtectionRelease(&binding->operations);
    NdisAcquireSpinLock(&binding->lock);
    binding->operations_drained = 1;
    NdisReleaseSpinLock(&binding->lock);
    return status;
}
#endif
NDIS_STATUS KvpFileBindingReleaseClaim(KVP_FILE_BINDING_LAB *binding)
{
    int release;
    if (!binding) return NDIS_STATUS_INVALID_DATA;
    NdisAcquireSpinLock(&binding->lock);
    if (!binding->closed || !binding->operations_drained) {
        NdisReleaseSpinLock(&binding->lock);
        return NDIS_STATUS_NOT_ACCEPTED;
    }
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
    if (binding->candidate_claim_transferred) {
        NdisReleaseSpinLock(&binding->lock);
        return NDIS_STATUS_NOT_ACCEPTED;
    }
#endif
    release = !binding->claim_released && binding->bound && binding->registry != NULL;
    binding->claim_released = 1;
    NdisReleaseSpinLock(&binding->lock);
    if (release)
        KvpInstanceReleaseClaim(binding->registry, binding->luid, binding->generation, binding);
    return NDIS_STATUS_SUCCESS;
}
NDIS_STATUS KvpFileBindingClose(KVP_FILE_BINDING_LAB *binding)
{
    NDIS_STATUS status = KvpFileBindingStop(binding);
    if (status != NDIS_STATUS_SUCCESS) return status;
    return KvpFileBindingReleaseClaim(binding);
}
