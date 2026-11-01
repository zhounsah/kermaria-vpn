/* LAB_ONLY: nonblocking retirement mechanics, not wired to control/NDIS. */
#include "kvp_rx_retirement_lab.h"

static VOID KvpRxRetirementFinish(KVP_RX_RETIREMENT_LAB *owner)
{
    /* The queue was sealed and purged before this function was selected.
     * No owner lock is held while taking the registry lock. */
    KvpInstanceReleaseClaim(owner->registry, owner->luid, owner->generation, owner->claimant);
    KvpInstanceRelease(owner->entry);
    NdisAcquireSpinLock(&owner->lock);
    owner->entry = NULL;
    owner->phase = KVP_RX_RETIRE_DONE;
    NdisReleaseSpinLock(&owner->lock);
}
NDIS_STATUS KvpRxRetirementInitialize(KVP_RX_RETIREMENT_LAB *owner,
    KVP_INSTANCE_REGISTRY_LAB *registry, ULONG64 luid, ULONG64 generation, PVOID old_claimant)
{
    KVP_INSTANCE_ENTRY_LAB *entry;
    NDIS_STATUS status;
    ULONG64 incarnation = 0;
    if (!owner || !registry || !old_claimant || old_claimant == owner) return NDIS_STATUS_INVALID_DATA;
    entry = KvpInstanceAcquireClaim(registry, luid, generation, old_claimant);
    if (!entry) return NDIS_STATUS_NOT_ACCEPTED;
    status = KvpInstanceTransferClaimForRetirement(registry, luid, generation, old_claimant, owner,
        &incarnation);
    if (status != NDIS_STATUS_SUCCESS) { KvpInstanceRelease(entry); return status; }
    NdisZeroMemory(owner, sizeof(*owner));
    NdisAllocateSpinLock(&owner->lock);
    KvpRxDetachedInitialize(&owner->queue);
    owner->registry = registry; owner->entry = entry; owner->claimant = owner;
    owner->luid = luid; owner->generation = generation;
    owner->incarnation = incarnation;
    owner->phase = KVP_RX_RETIRE_LIVE;
    if (KvpRxDetachedOpen(&owner->queue) != NDIS_STATUS_SUCCESS) {
        KvpRxDetachedDestroy(&owner->queue);
        NdisFreeSpinLock(&owner->lock);
        KvpInstanceReleaseClaim(registry, luid, generation, owner);
        KvpInstanceRelease(entry);
        return NDIS_STATUS_FAILURE;
    }
    return NDIS_STATUS_SUCCESS;
}
VOID KvpRxRetirementDestroy(KVP_RX_RETIREMENT_LAB *owner)
{
    /* DONE and external entrant quiescence are mandatory preconditions. */
    KvpRxDetachedDestroy(&owner->queue);
    NdisFreeSpinLock(&owner->lock);
    NdisZeroMemory(owner, sizeof(*owner));
}
NDIS_STATUS KvpRxRetirementStage(KVP_RX_RETIREMENT_LAB *owner, const UCHAR *frame,
    ULONG length, KVP_RX_RETIREMENT_TICKET *ticket)
{
    NDIS_STATUS status = NDIS_STATUS_NOT_ACCEPTED;
    if (!owner || !ticket) return NDIS_STATUS_INVALID_DATA;
    NdisAcquireSpinLock(&owner->lock);
    if (owner->phase == KVP_RX_RETIRE_LIVE)
        status = KvpRxDetachedStage(&owner->queue, frame, length, &ticket->inner);
    if (status == NDIS_STATUS_SUCCESS) {
        ticket->owner = owner; ticket->incarnation = owner->incarnation;
    }
    NdisReleaseSpinLock(&owner->lock);
    return status;
}
NDIS_STATUS KvpRxRetirementCommit(KVP_RX_RETIREMENT_LAB *owner,
    const KVP_RX_RETIREMENT_TICKET *ticket)
{
    NDIS_STATUS status = NDIS_STATUS_NOT_ACCEPTED;
    if (!owner || !ticket || ticket->owner != owner) return NDIS_STATUS_INVALID_DATA;
    NdisAcquireSpinLock(&owner->lock);
    if (owner->phase == KVP_RX_RETIRE_LIVE && ticket->incarnation == owner->incarnation)
        status = KvpRxDetachedCommit(&owner->queue, &ticket->inner);
    NdisReleaseSpinLock(&owner->lock);
    return status;
}
NDIS_STATUS KvpRxRetirementTake(KVP_RX_RETIREMENT_LAB *owner, UCHAR *destination,
    ULONG capacity, ULONG *length, KVP_RX_RETIREMENT_TICKET *ticket)
{
    NDIS_STATUS status = NDIS_STATUS_NOT_ACCEPTED;
    if (!owner || !ticket) return NDIS_STATUS_INVALID_DATA;
    NdisAcquireSpinLock(&owner->lock);
    if (owner->phase == KVP_RX_RETIRE_LIVE)
        status = KvpRxDetachedTake(&owner->queue, destination, capacity, length, &ticket->inner);
    if (status == NDIS_STATUS_SUCCESS) {
        ticket->owner = owner; ticket->incarnation = owner->incarnation;
    }
    NdisReleaseSpinLock(&owner->lock);
    return status;
}
NDIS_STATUS KvpRxRetirementDiscard(KVP_RX_RETIREMENT_LAB *owner,
    const KVP_RX_RETIREMENT_TICKET *ticket)
{
    NDIS_STATUS status = NDIS_STATUS_NOT_ACCEPTED;
    if (!owner || !ticket || ticket->owner != owner) return NDIS_STATUS_INVALID_DATA;
    NdisAcquireSpinLock(&owner->lock);
    if (owner->phase == KVP_RX_RETIRE_LIVE && ticket->incarnation == owner->incarnation)
        status = KvpRxDetachedDiscard(&owner->queue, &ticket->inner);
    NdisReleaseSpinLock(&owner->lock);
    return status;
}
VOID KvpRxRetirementSeal(KVP_RX_RETIREMENT_LAB *owner)
{
    int finish = 0;
    NdisAcquireSpinLock(&owner->lock);
    if (owner->phase == KVP_RX_RETIRE_LIVE) {
        owner->phase = KVP_RX_RETIRE_SEALED;
        if (KvpRxDetachedStop(&owner->queue) == 0) {
            owner->phase = KVP_RX_RETIRE_FINALIZING; finish = 1;
        }
    }
    NdisReleaseSpinLock(&owner->lock);
    if (finish) KvpRxRetirementFinish(owner);
}
NDIS_STATUS KvpRxRetirementRelease(KVP_RX_RETIREMENT_LAB *owner,
    const KVP_RX_RETIREMENT_TICKET *ticket)
{
    int finish = 0;
    NDIS_STATUS status;
    if (!owner || !ticket || ticket->owner != owner) return NDIS_STATUS_INVALID_DATA;
    NdisAcquireSpinLock(&owner->lock);
    status = ticket->incarnation == owner->incarnation
        ? KvpRxDetachedRelease(&owner->queue, &ticket->inner) : NDIS_STATUS_NOT_ACCEPTED;
    if (status == NDIS_STATUS_SUCCESS && owner->phase == KVP_RX_RETIRE_SEALED &&
        KvpRxDetachedStop(&owner->queue) == 0) {
        owner->phase = KVP_RX_RETIRE_FINALIZING; finish = 1;
    }
    NdisReleaseSpinLock(&owner->lock);
    if (finish) KvpRxRetirementFinish(owner);
    return status;
}
int KvpRxRetirementPhase(KVP_RX_RETIREMENT_LAB *owner)
{
    int phase;
    NdisAcquireSpinLock(&owner->lock);
    phase = owner->phase;
    NdisReleaseSpinLock(&owner->lock);
    return phase;
}
