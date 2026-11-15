/* LAB_ONLY; no external publication or control device dependency. */
#include "kvp_instance_registry_lab.h"
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
#include "kvp_session_state_lab.h"
#endif

NDIS_STATUS KvpInstanceRegistryInitialize(KVP_INSTANCE_REGISTRY_LAB *registry,
    ULONG64 initial_generation)
{
    if (registry == NULL || initial_generation == 0) return NDIS_STATUS_INVALID_DATA;
    NdisZeroMemory(registry, sizeof(*registry));
    NdisAllocateSpinLock(&registry->lock);
    registry->next_generation = initial_generation;
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
    registry->next_retirement_generation = initial_generation;
#endif
    return NDIS_STATUS_SUCCESS;
}
VOID KvpInstanceRegistryDestroy(KVP_INSTANCE_REGISTRY_LAB *registry)
{
    NdisFreeSpinLock(&registry->lock);
}
VOID KvpInstanceEntryInitialize(KVP_INSTANCE_ENTRY_LAB *entry)
{
    NdisZeroMemory(entry, sizeof(*entry));
    ExInitializeRundownProtection(&entry->users);
}
static int KvpInstanceBytesEqual(const UCHAR *a, const UCHAR *b, ULONG length)
{
    ULONG i; for (i = 0; i < length; ++i) if (a[i] != b[i]) return 0; return 1;
}
static NDIS_STATUS KvpInstancePublishInternal(KVP_INSTANCE_REGISTRY_LAB *registry,
    KVP_INSTANCE_ENTRY_LAB *entry, ULONG64 luid, PVOID adapter,
    const UCHAR *instance_id, const UCHAR *mac)
{
    ULONG i, vacant = KVP_INSTANCE_REGISTRY_CAPACITY;
    UCHAR id_nonzero = 0, mac_nonzero = 0;
    NDIS_STATUS status = NDIS_STATUS_NOT_ACCEPTED;
    if (!registry || !entry || !luid || !adapter) return NDIS_STATUS_INVALID_DATA;
    if ((instance_id == NULL) != (mac == NULL)) return NDIS_STATUS_INVALID_DATA;
    if (instance_id) {
        for (i = 0; i < 16; ++i) id_nonzero = (UCHAR)(id_nonzero | instance_id[i]);
        for (i = 0; i < 6; ++i) mac_nonzero = (UCHAR)(mac_nonzero | mac[i]);
        if (!id_nonzero || !mac_nonzero || (mac[0] & 1u) != 0u) return NDIS_STATUS_INVALID_DATA;
    }
    NdisAcquireSpinLock(&registry->lock);
    if (entry->published || entry->generation || !registry->next_generation) goto done;
    for (i = 0; i < KVP_INSTANCE_REGISTRY_CAPACITY; ++i) {
        if (!registry->entries[i]) vacant = i;
        else if (registry->entries[i]->luid == luid || (instance_id &&
            registry->entries[i]->has_identity &&
            (KvpInstanceBytesEqual(registry->entries[i]->instance_id, instance_id, 16) ||
             KvpInstanceBytesEqual(registry->entries[i]->mac, mac, 6)))) goto done;
    }
    if (vacant == KVP_INSTANCE_REGISTRY_CAPACITY) goto done;
    entry->luid = luid;
    entry->adapter = adapter;
    if (instance_id) {
        for (i = 0; i < 16; ++i) entry->instance_id[i] = instance_id[i];
        for (i = 0; i < 6; ++i) entry->mac[i] = mac[i];
        entry->has_identity = 1;
    }
    entry->generation = registry->next_generation++;
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
    entry->candidate_registry = registry;
    entry->candidate_paused = 1;
    entry->candidate_epoch = 1;
#endif
    entry->published = 1;
    registry->entries[vacant] = entry;
    status = NDIS_STATUS_SUCCESS;
done:
    NdisReleaseSpinLock(&registry->lock);
    return status;
}
NDIS_STATUS KvpInstancePublish(KVP_INSTANCE_REGISTRY_LAB *registry,
    KVP_INSTANCE_ENTRY_LAB *entry, ULONG64 luid, PVOID adapter)
{
    return KvpInstancePublishInternal(registry, entry, luid, adapter, NULL, NULL);
}
NDIS_STATUS KvpInstancePublishWithIdentity(KVP_INSTANCE_REGISTRY_LAB *registry,
    KVP_INSTANCE_ENTRY_LAB *entry, ULONG64 luid, PVOID adapter,
    const UCHAR instance_id[16], const UCHAR mac[6])
{
    if (!instance_id || !mac) return NDIS_STATUS_INVALID_DATA;
    return KvpInstancePublishInternal(registry, entry, luid, adapter, instance_id, mac);
}
KVP_INSTANCE_ENTRY_LAB *KvpInstanceAcquire(KVP_INSTANCE_REGISTRY_LAB *registry,
    ULONG64 luid, ULONG64 generation)
{
    ULONG i;
    KVP_INSTANCE_ENTRY_LAB *result = NULL;
    if (!registry || !luid || !generation) return NULL;
    NdisAcquireSpinLock(&registry->lock);
    for (i = 0; i < KVP_INSTANCE_REGISTRY_CAPACITY; ++i) {
        KVP_INSTANCE_ENTRY_LAB *entry = registry->entries[i];
        if (entry && entry->published && entry->luid == luid && entry->generation == generation) {
            if (ExAcquireRundownProtection(&entry->users)) result = entry;
            break;
        }
    }
    NdisReleaseSpinLock(&registry->lock);
    return result;
}
VOID KvpInstanceRelease(KVP_INSTANCE_ENTRY_LAB *entry)
{
    ExReleaseRundownProtection(&entry->users);
}
NDIS_STATUS KvpInstanceQueryGeneration(KVP_INSTANCE_REGISTRY_LAB *registry,
    ULONG64 luid, ULONG64 *generation)
{
    ULONG i;
    NDIS_STATUS status = NDIS_STATUS_NOT_ACCEPTED;
    if (!registry || !luid || !generation) return NDIS_STATUS_INVALID_DATA;
    NdisAcquireSpinLock(&registry->lock);
    for (i = 0; i < KVP_INSTANCE_REGISTRY_CAPACITY; ++i) {
        KVP_INSTANCE_ENTRY_LAB *entry = registry->entries[i];
        if (entry && entry->published && entry->luid == luid) {
            *generation = entry->generation;
            status = NDIS_STATUS_SUCCESS;
            break;
        }
    }
    NdisReleaseSpinLock(&registry->lock);
    return status;
}
NDIS_STATUS KvpInstanceQueryIdentity(KVP_INSTANCE_REGISTRY_LAB *registry,
    ULONG64 luid, ULONG64 *generation, UCHAR instance_id[16], UCHAR mac[6])
{
    ULONG i, j;
    NDIS_STATUS status = NDIS_STATUS_NOT_ACCEPTED;
    if (!registry || !luid || !generation || !instance_id || !mac) return NDIS_STATUS_INVALID_DATA;
    NdisAcquireSpinLock(&registry->lock);
    for (i = 0; i < KVP_INSTANCE_REGISTRY_CAPACITY; ++i) {
        KVP_INSTANCE_ENTRY_LAB *entry = registry->entries[i];
        if (entry && entry->published && entry->luid == luid && entry->has_identity) {
            *generation = entry->generation;
            for (j = 0; j < 16; ++j) instance_id[j] = entry->instance_id[j];
            for (j = 0; j < 6; ++j) mac[j] = entry->mac[j];
            status = NDIS_STATUS_SUCCESS;
            break;
        }
    }
    NdisReleaseSpinLock(&registry->lock);
    return status;
}
NDIS_STATUS KvpInstanceClaim(KVP_INSTANCE_REGISTRY_LAB *registry,
    ULONG64 luid, ULONG64 generation, PVOID claimant)
{
    ULONG i;
    NDIS_STATUS status = NDIS_STATUS_NOT_ACCEPTED;
    if (!registry || !luid || !generation || !claimant) return NDIS_STATUS_INVALID_DATA;
    NdisAcquireSpinLock(&registry->lock);
    for (i = 0; i < KVP_INSTANCE_REGISTRY_CAPACITY; ++i) {
        KVP_INSTANCE_ENTRY_LAB *entry = registry->entries[i];
        if (entry && entry->published && entry->luid == luid && entry->generation == generation) {
            if (!entry->claimant
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
                && !entry->candidate_paused && !entry->candidate_epoch_exhausted && entry->candidate_epoch != 0
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
                && !entry->trial_revocation_session
#endif
#endif
                ) {
                entry->claimant = claimant;
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
                entry->candidate_claim_epoch = entry->candidate_epoch;
                entry->candidate_claim_generation = 0;
#endif
                status = NDIS_STATUS_SUCCESS;
            }
            break;
        }
    }
    NdisReleaseSpinLock(&registry->lock);
    return status;
}
KVP_INSTANCE_ENTRY_LAB *KvpInstanceAcquireClaim(KVP_INSTANCE_REGISTRY_LAB *registry,
    ULONG64 luid, ULONG64 generation, PVOID claimant)
{
    ULONG i;
    KVP_INSTANCE_ENTRY_LAB *result = NULL;
    if (!registry || !luid || !generation || !claimant) return NULL;
    NdisAcquireSpinLock(&registry->lock);
    for (i = 0; i < KVP_INSTANCE_REGISTRY_CAPACITY; ++i) {
        KVP_INSTANCE_ENTRY_LAB *entry = registry->entries[i];
        if (entry && entry->published && entry->luid == luid &&
            entry->generation == generation && entry->claimant == claimant) {
            if (ExAcquireRundownProtection(&entry->users)) result = entry;
            break;
        }
    }
    NdisReleaseSpinLock(&registry->lock);
    return result;
}
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
NDIS_STATUS KvpInstanceAcquireClaimForDrain(KVP_INSTANCE_REGISTRY_LAB *registry,
    ULONG64 luid, ULONG64 generation, PVOID claimant,
    KVP_INSTANCE_ENTRY_LAB **result, int *retired)
{
    ULONG i;
    NDIS_STATUS status = NDIS_STATUS_NOT_ACCEPTED;
    if (!registry || !luid || !generation || !claimant || !result || !retired)
        return NDIS_STATUS_INVALID_DATA;
    *result = NULL; *retired = 0;
    NdisAcquireSpinLock(&registry->lock);
    for (i = 0; i < KVP_INSTANCE_REGISTRY_CAPACITY; ++i) {
        KVP_INSTANCE_ENTRY_LAB *entry = registry->entries[i];
        if (entry && entry->luid == luid && entry->generation == generation) {
            if (!entry->published) { *retired = 1; status = NDIS_STATUS_SUCCESS; }
            else if (entry->claimant == claimant && ExAcquireRundownProtection(&entry->users)) {
                *result = entry; status = NDIS_STATUS_SUCCESS;
            }
            break;
        }
    }
    /* A successful BIND proves the generation was published. Its absence
     * means owner withdrawal completed; no other path removes an entry. */
    if (i == KVP_INSTANCE_REGISTRY_CAPACITY) { *retired = 1; status = NDIS_STATUS_SUCCESS; }
    NdisReleaseSpinLock(&registry->lock);
    return status;
}
KVP_INSTANCE_ENTRY_LAB *KvpInstanceAcquireClaimGeneration(KVP_INSTANCE_REGISTRY_LAB *registry,
    ULONG64 luid, ULONG64 generation, PVOID claimant, ULONG64 claim_generation)
{
    ULONG i;
    KVP_INSTANCE_ENTRY_LAB *result = NULL;
    if (!registry || !luid || !generation || !claimant || !claim_generation) return NULL;
    NdisAcquireSpinLock(&registry->lock);
    for (i = 0; i < KVP_INSTANCE_REGISTRY_CAPACITY; ++i) {
        KVP_INSTANCE_ENTRY_LAB *entry = registry->entries[i];
        if (entry && entry->published && entry->luid == luid &&
            entry->generation == generation && entry->claimant == claimant &&
            entry->candidate_claim_generation == claim_generation) {
            if (ExAcquireRundownProtection(&entry->users)) result = entry;
            break;
        }
    }
    NdisReleaseSpinLock(&registry->lock);
    return result;
}
KVP_INSTANCE_ENTRY_LAB *KvpInstanceAcquireActiveDataClaimGeneration(
    KVP_INSTANCE_REGISTRY_LAB *registry, ULONG64 luid, ULONG64 generation,
    PVOID claimant, ULONG64 claim_generation)
{
    ULONG i;
    KVP_INSTANCE_ENTRY_LAB *result = NULL;
    if (!registry || !luid || !generation || !claimant || !claim_generation) return NULL;
    NdisAcquireSpinLock(&registry->lock);
    for (i = 0; i < KVP_INSTANCE_REGISTRY_CAPACITY; ++i) {
        KVP_INSTANCE_ENTRY_LAB *entry = registry->entries[i];
        if (entry && entry->published && entry->luid == luid &&
            entry->generation == generation && entry->claimant == claimant &&
            entry->candidate_claim_generation == claim_generation) {
            if (!entry->candidate_paused && !entry->candidate_epoch_exhausted &&
                entry->candidate_claim_epoch == entry->candidate_epoch &&
                entry->candidate_session != NULL &&
                entry->candidate_session == entry->candidate_owner) {
                KVP_SESSION_STATE_LAB *state = (KVP_SESSION_STATE_LAB *)entry->candidate_session;
                NdisAcquireSpinLock(&state->lock);
                if (state->phase == KVP_SESSION_ACTIVE && !state->drain_started &&
                    KvpSessionLeaseCurrentForData(&state->lease, entry) &&
                    ExAcquireRundownProtection(&entry->users))
                    result = entry;
                NdisReleaseSpinLock(&state->lock);
            }
            break;
        }
    }
    NdisReleaseSpinLock(&registry->lock);
    return result;
}
NDIS_STATUS KvpInstanceTransferClaimForRetirement(KVP_INSTANCE_REGISTRY_LAB *registry,
    ULONG64 luid, ULONG64 generation, PVOID old_claimant, PVOID retirement_claimant,
    ULONG64 *retirement_generation)
{
    ULONG i;
    NDIS_STATUS status = NDIS_STATUS_NOT_ACCEPTED;
    if (retirement_generation) *retirement_generation = 0;
    if (!registry || !luid || !generation || !old_claimant || !retirement_claimant ||
        !retirement_generation || old_claimant == retirement_claimant)
        return NDIS_STATUS_INVALID_DATA;
    NdisAcquireSpinLock(&registry->lock);
    for (i = 0; i < KVP_INSTANCE_REGISTRY_CAPACITY; ++i) {
        KVP_INSTANCE_ENTRY_LAB *entry = registry->entries[i];
        if (entry && entry->luid == luid && entry->generation == generation) {
            if (entry->published && entry->claimant == old_claimant &&
                entry->candidate_session == NULL && registry->next_retirement_generation != 0) {
                *retirement_generation = registry->next_retirement_generation++;
                entry->claimant = retirement_claimant;
                entry->candidate_claim_generation = *retirement_generation;
                entry->candidate_owner = NULL;
                entry->candidate_claim_epoch = 0;
                status = NDIS_STATUS_SUCCESS;
            }
            break;
        }
    }
    NdisReleaseSpinLock(&registry->lock);
    return status;
}
NDIS_STATUS KvpInstanceTransferActiveClaim(KVP_INSTANCE_REGISTRY_LAB *registry,
    ULONG64 luid, ULONG64 generation, PVOID old_claimant, PVOID new_claimant,
    PVOID expected_session, ULONG64 *claim_generation)
{
    ULONG i;
    NDIS_STATUS status = NDIS_STATUS_NOT_ACCEPTED;
    if (claim_generation) *claim_generation = 0;
    if (!registry || !luid || !generation || !old_claimant || !new_claimant ||
        old_claimant == new_claimant || !expected_session || !claim_generation)
        return NDIS_STATUS_INVALID_DATA;
    NdisAcquireSpinLock(&registry->lock);
    for (i = 0; i < KVP_INSTANCE_REGISTRY_CAPACITY; ++i) {
        KVP_INSTANCE_ENTRY_LAB *entry = registry->entries[i];
        if (entry && entry->luid == luid && entry->generation == generation) {
            if (entry->published && !entry->candidate_paused && !entry->candidate_epoch_exhausted &&
                entry->candidate_epoch != 0 && entry->candidate_claim_epoch == entry->candidate_epoch &&
                entry->claimant == old_claimant && entry->candidate_owner == expected_session &&
                entry->candidate_session == NULL && registry->next_retirement_generation != 0) {
                KVP_SESSION_STATE_LAB *state = (KVP_SESSION_STATE_LAB *)expected_session;
                NdisAcquireSpinLock(&state->lock);
                if (state->phase == KVP_SESSION_ACTIVE && !state->drain_started) {
                    *claim_generation = registry->next_retirement_generation++;
                    entry->claimant = new_claimant;
                    entry->candidate_claim_generation = *claim_generation;
                    status = NDIS_STATUS_SUCCESS;
                }
                NdisReleaseSpinLock(&state->lock);
            }
            break;
        }
    }
    NdisReleaseSpinLock(&registry->lock);
    return status;
}
#endif
VOID KvpInstanceReleaseClaim(KVP_INSTANCE_REGISTRY_LAB *registry,
    ULONG64 luid, ULONG64 generation, PVOID claimant)
{
    ULONG i;
    if (!registry || !luid || !generation || !claimant) return;
    NdisAcquireSpinLock(&registry->lock);
    for (i = 0; i < KVP_INSTANCE_REGISTRY_CAPACITY; ++i) {
        KVP_INSTANCE_ENTRY_LAB *entry = registry->entries[i];
        if (entry && entry->luid == luid && entry->generation == generation && entry->claimant == claimant) {
            entry->claimant = NULL;
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
            entry->candidate_claim_epoch = 0;
            entry->candidate_claim_generation = 0;
#endif
            break;
        }
    }
    NdisReleaseSpinLock(&registry->lock);
}
NDIS_STATUS KvpInstanceWithdrawAndDrain(KVP_INSTANCE_REGISTRY_LAB *registry,
    KVP_INSTANCE_ENTRY_LAB *entry)
{
    ULONG i;
    int found = 0;
    if (!registry || !entry) return NDIS_STATUS_INVALID_DATA;
    NdisAcquireSpinLock(&registry->lock);
    for (i = 0; i < KVP_INSTANCE_REGISTRY_CAPACITY; ++i) {
        if (registry->entries[i] == entry && entry->published) {
            entry->published = 0;
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
            /* No new lookup can reach the session after Halt withdrawal.
             * Existing protected reservations drain with entry->users. */
            entry->candidate_session = NULL;
            entry->candidate_owner = NULL;
            entry->candidate_paused = 1;
#endif
            found = 1;
            break;
        }
    }
    NdisReleaseSpinLock(&registry->lock);
    if (!found) return NDIS_STATUS_NOT_ACCEPTED;
    ExWaitForRundownProtectionRelease(&entry->users);
    NdisAcquireSpinLock(&registry->lock);
    entry->withdrawal_drained = 1;
    registry->entries[i] = NULL;
    NdisReleaseSpinLock(&registry->lock);
    return NDIS_STATUS_SUCCESS;
}
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
NDIS_STATUS KvpInstanceRecordHaltDrain(KVP_INSTANCE_REGISTRY_LAB *registry,
    const KVP_INSTANCE_ENTRY_LAB *entry)
{
    KVP_TERMINAL_DRAIN_LAB *receipt;
    if (!registry || !entry || KeGetCurrentIrql() != PASSIVE_LEVEL)
        return NDIS_STATUS_INVALID_DATA;
    NdisAcquireSpinLock(&registry->lock);
    if (entry->published || !entry->withdrawal_drained || !entry->luid || !entry->generation ||
        entry->candidate_registry != registry) {
        NdisReleaseSpinLock(&registry->lock);
        return NDIS_STATUS_NOT_ACCEPTED;
    }
    receipt = &registry->terminal_drains[registry->terminal_drain_next];
    receipt->luid = entry->luid;
    receipt->generation = entry->generation;
    registry->terminal_drain_next = (registry->terminal_drain_next + 1) % KVP_TERMINAL_DRAIN_CAPACITY;
    NdisReleaseSpinLock(&registry->lock);
    return NDIS_STATUS_SUCCESS;
}
BOOLEAN KvpInstanceHaltDrained(KVP_INSTANCE_REGISTRY_LAB *registry,
    ULONG64 luid, ULONG64 generation)
{
    ULONG i;
    BOOLEAN found = FALSE;
    if (!registry || !luid || !generation) return FALSE;
    NdisAcquireSpinLock(&registry->lock);
    for (i = 0; i < KVP_TERMINAL_DRAIN_CAPACITY; ++i) {
        if (registry->terminal_drains[i].luid == luid &&
            registry->terminal_drains[i].generation == generation) {
            found = TRUE;
            break;
        }
    }
    NdisReleaseSpinLock(&registry->lock);
    return found;
}
#endif
