/* LAB_ONLY: nonblocking retirement mechanics, not wired to control/NDIS. */
#include "kvp_rx_retirement_lab.h"
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
static KVP_TRIAL_EFFECT_LAB *KvpRxTrialDetachLocked(KVP_RX_RETIREMENT_LAB *owner, ULONG slot, ULONG64 serial)
{
    KVP_TRIAL_EFFECT_LAB *effect=NULL;
    if (slot<KVP_RX_DETACHED_CAPACITY && owner->trial_serials[slot]==serial) {
        effect=owner->trial_effects[slot]; owner->trial_effects[slot]=NULL;
        owner->trial_serials[slot]=0; owner->trial_states[slot]=0;
    }
    return effect;
}
static NDIS_STATUS KvpRxTrialFreeEffect(KVP_TRIAL_EFFECT_LAB *effect)
{
    NDIS_STATUS status;
    if (!effect) return NDIS_STATUS_SUCCESS;
    status=KvpDriverTrialEffectDispose(effect);
    return status; /* failure quarantines storage and pin */
}
#endif

static VOID KvpRxRetirementFinish(KVP_RX_RETIREMENT_LAB *owner)
{
    VOID (*on_done)(KVP_RX_RETIREMENT_LAB *, PVOID) = NULL;
    PVOID done_context = NULL;
    /* The queue was sealed and purged before this function was selected.
     * No owner lock is held while taking the registry lock. Owner and registry
     * lifetime is externally protected, including during this call. */
    KvpInstanceReleaseClaim(owner->registry, owner->luid, owner->generation, owner->claimant);
    NdisAcquireSpinLock(&owner->lock);
    owner->phase = KVP_RX_RETIRE_DONE;
    if (owner->file_detached && !owner->destruction_claimed && owner->on_done) {
        owner->destruction_claimed = 1;
        on_done = owner->on_done; done_context = owner->done_context;
    }
    NdisReleaseSpinLock(&owner->lock);
    if (on_done) on_done(owner, done_context); /* no owner access follows */
}
static int KvpRxRetirementTryFinishLocked(KVP_RX_RETIREMENT_LAB *owner)
{
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
    ULONG i;
    for(i=0;i<KVP_RX_DETACHED_CAPACITY;++i)
        if(owner->trial_effects[i] || owner->trial_serials[i] || owner->trial_states[i]) return 0;
#endif
    if (owner->phase != KVP_RX_RETIRE_SEALED || owner->pending_stages || owner->worker_refs ||
        KvpRxDetachedStop(&owner->queue) != 0)
        return 0;
    owner->phase = KVP_RX_RETIRE_FINALIZING;
    return 1;
}
/* Called under owner->lock; a serial is never reused for this owner. */
static int KvpRxRetirementWorkerMatchesLocked(KVP_RX_RETIREMENT_LAB *owner,
    const KVP_RX_RETIREMENT_WORKER_TICKET *worker)
{
    return worker && worker->owner == owner && worker->incarnation == owner->incarnation &&
        worker->slot < KVP_RX_DETACHED_CAPACITY && worker->serial &&
        owner->worker_serials[worker->slot] == worker->serial &&
        owner->worker_entries[worker->slot] == worker->instance && worker->instance;
}
static KVP_INSTANCE_ENTRY_LAB *KvpRxRetirementAcquireCurrent(KVP_RX_RETIREMENT_LAB *owner)
{
    if (owner->require_active_session)
        return KvpInstanceAcquireActiveDataClaimGeneration(owner->registry, owner->luid,
            owner->generation, owner->claimant, owner->incarnation);
    return KvpInstanceAcquireClaimGeneration(owner->registry, owner->luid,
        owner->generation, owner->claimant, owner->incarnation);
}
NDIS_STATUS KvpRxRetirementPrepareActive(KVP_RX_RETIREMENT_LAB *owner)
{
    if (!owner) return NDIS_STATUS_INVALID_DATA;
    NdisZeroMemory(owner, sizeof(*owner));
    NdisAllocateSpinLock(&owner->lock);
    KvpRxDetachedInitialize(&owner->queue);
    if (KvpRxDetachedOpen(&owner->queue) != NDIS_STATUS_SUCCESS) {
        KvpRxDetachedDestroy(&owner->queue);
        NdisFreeSpinLock(&owner->lock);
        NdisZeroMemory(owner, sizeof(*owner));
        return NDIS_STATUS_FAILURE;
    }
    owner->phase = KVP_RX_RETIRE_PREPARED;
    return NDIS_STATUS_SUCCESS;
}
NDIS_STATUS KvpRxRetirementAdoptTransferred(KVP_RX_RETIREMENT_LAB *owner,
    KVP_INSTANCE_REGISTRY_LAB *registry, ULONG64 luid, ULONG64 generation,
    ULONG64 claim_generation)
{
    NDIS_STATUS status = NDIS_STATUS_NOT_ACCEPTED;
    if (!owner || !registry || !luid || !generation || !claim_generation)
        return NDIS_STATUS_INVALID_DATA;
    NdisAcquireSpinLock(&owner->lock);
    if (owner->phase == KVP_RX_RETIRE_PREPARED) {
        owner->registry = registry; owner->claimant = owner;
        owner->luid = luid; owner->generation = generation;
        owner->incarnation = claim_generation;
        owner->require_active_session = 1;
        owner->next_worker_serial = 1;
        owner->phase = KVP_RX_RETIRE_LIVE;
        status = NDIS_STATUS_SUCCESS;
    }
    NdisReleaseSpinLock(&owner->lock);
    return status;
}
NDIS_STATUS KvpRxRetirementDestroyPrepared(KVP_RX_RETIREMENT_LAB *owner)
{
    int prepared;
    if (!owner) return NDIS_STATUS_INVALID_DATA;
    NdisAcquireSpinLock(&owner->lock);
    prepared = owner->phase == KVP_RX_RETIRE_PREPARED;
    NdisReleaseSpinLock(&owner->lock);
    if (!prepared) return NDIS_STATUS_NOT_ACCEPTED;
    KvpRxDetachedDestroy(&owner->queue);
    NdisFreeSpinLock(&owner->lock);
    NdisZeroMemory(owner, sizeof(*owner));
    return NDIS_STATUS_SUCCESS;
}
NDIS_STATUS KvpRxRetirementSetFinalizer(KVP_RX_RETIREMENT_LAB *owner,
    VOID (*on_done)(KVP_RX_RETIREMENT_LAB *, PVOID), PVOID context)
{
    NDIS_STATUS status = NDIS_STATUS_NOT_ACCEPTED;
    if (!owner || !on_done) return NDIS_STATUS_INVALID_DATA;
    NdisAcquireSpinLock(&owner->lock);
    if (owner->phase == KVP_RX_RETIRE_PREPARED && !owner->on_done) {
        owner->on_done = on_done; owner->done_context = context;
        status = NDIS_STATUS_SUCCESS;
    }
    NdisReleaseSpinLock(&owner->lock);
    return status;
}
NDIS_STATUS KvpRxRetirementDetachFile(KVP_RX_RETIREMENT_LAB *owner)
{
    VOID (*on_done)(KVP_RX_RETIREMENT_LAB *, PVOID) = NULL;
    PVOID done_context = NULL;
    if (!owner) return NDIS_STATUS_INVALID_DATA;
    NdisAcquireSpinLock(&owner->lock);
    if (owner->file_detached || !owner->on_done) {
        NdisReleaseSpinLock(&owner->lock);
        return NDIS_STATUS_NOT_ACCEPTED;
    }
    owner->file_detached = 1;
    if (owner->phase == KVP_RX_RETIRE_DONE && !owner->destruction_claimed) {
        owner->destruction_claimed = 1;
        on_done = owner->on_done; done_context = owner->done_context;
    }
    NdisReleaseSpinLock(&owner->lock);
    if (on_done) on_done(owner, done_context); /* no owner access follows */
    return NDIS_STATUS_SUCCESS;
}
NDIS_STATUS KvpRxRetirementAbortPreparedTransferred(KVP_RX_RETIREMENT_LAB *owner,
    KVP_INSTANCE_REGISTRY_LAB *registry, ULONG64 luid, ULONG64 generation)
{
    int prepared;
    VOID (*on_done)(KVP_RX_RETIREMENT_LAB *, PVOID) = NULL;
    PVOID done_context = NULL;
    if (!owner || !registry || !luid || !generation) return NDIS_STATUS_INVALID_DATA;
    NdisAcquireSpinLock(&owner->lock);
    prepared = owner->phase == KVP_RX_RETIRE_PREPARED;
    if (prepared) owner->phase = KVP_RX_RETIRE_FINALIZING;
    NdisReleaseSpinLock(&owner->lock);
    if (!prepared) return NDIS_STATUS_NOT_ACCEPTED;
    KvpInstanceReleaseClaim(registry, luid, generation, owner);
    NdisAcquireSpinLock(&owner->lock);
    owner->phase = KVP_RX_RETIRE_DONE;
    if (owner->file_detached && !owner->destruction_claimed && owner->on_done) {
        owner->destruction_claimed = 1;
        on_done = owner->on_done; done_context = owner->done_context;
    }
    NdisReleaseSpinLock(&owner->lock);
    if (on_done) on_done(owner, done_context); /* no owner access follows */
    return NDIS_STATUS_SUCCESS;
}
NDIS_STATUS KvpRxRetirementInitializeTransferred(KVP_RX_RETIREMENT_LAB *owner,
    KVP_INSTANCE_REGISTRY_LAB *registry, ULONG64 luid, ULONG64 generation,
    ULONG64 claim_generation)
{
    NDIS_STATUS status;
    if (!owner || !registry || !luid || !generation || !claim_generation)
        return NDIS_STATUS_INVALID_DATA;
    status = KvpRxRetirementPrepareActive(owner);
    if (status != NDIS_STATUS_SUCCESS) {
        KvpInstanceReleaseClaim(registry, luid, generation, owner);
        return status;
    }
    status = KvpRxRetirementAdoptTransferred(owner, registry, luid, generation, claim_generation);
    if (status != NDIS_STATUS_SUCCESS) {
        (VOID)KvpRxRetirementDestroyPrepared(owner);
        KvpInstanceReleaseClaim(registry, luid, generation, owner);
    }
    return status;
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
    if (status == NDIS_STATUS_SUCCESS)
        status = KvpRxRetirementInitializeTransferred(owner, registry, luid, generation, incarnation);
    if (status == NDIS_STATUS_SUCCESS) {
        NdisAcquireSpinLock(&owner->lock);
        owner->require_active_session = 0; /* historical non-data retirement model */
        NdisReleaseSpinLock(&owner->lock);
    }
    KvpInstanceRelease(entry);
    return status;
}
VOID KvpRxRetirementDestroy(KVP_RX_RETIREMENT_LAB *owner)
{
    /* DONE and external entrant quiescence are mandatory preconditions. */
    KvpRxDetachedDestroy(&owner->queue);
    NdisFreeSpinLock(&owner->lock);
    NdisZeroMemory(owner, sizeof(*owner));
}
static NDIS_STATUS KvpRxRetirementStageImpl(KVP_RX_RETIREMENT_LAB *owner, const UCHAR *frame,
    ULONG length, KVP_RX_RETIREMENT_TICKET *ticket
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
    ,KVP_TRIAL_EFFECT_LAB *effect
#endif
    )
{
    NDIS_STATUS status = NDIS_STATUS_NOT_ACCEPTED;
    if (!owner || !ticket) return NDIS_STATUS_INVALID_DATA;
    NdisAcquireSpinLock(&owner->lock);
    if (owner->phase == KVP_RX_RETIRE_LIVE
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
        && (!effect || (owner->require_active_session && effect->release_owner==effect && effect->instance &&
            effect->number && effect->link.kind==KVP_LINK_EFFECT_RX_TRIAL &&
            effect->tuple.claimant==owner->claimant && effect->tuple.claim_generation==owner->incarnation &&
            effect->tuple.luid==owner->luid && effect->tuple.instance_generation==owner->generation))
#endif
        )
        status = KvpRxDetachedStage(&owner->queue, frame, length, &ticket->inner);
    if (status == NDIS_STATUS_SUCCESS) {
        ULONG slot = ticket->inner.slot;
        if (slot >= KVP_RX_DETACHED_CAPACITY || owner->pending_serials[slot]) {
            (VOID)KvpRxDetachedDiscard(&owner->queue, &ticket->inner);
            status = NDIS_STATUS_FAILURE;
        } else {
            owner->pending_serials[slot] = ticket->inner.serial;
            ++owner->pending_stages;
            ticket->owner = owner; ticket->incarnation = owner->incarnation;
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
            if (effect) {
                owner->trial_effects[slot]=effect; owner->trial_serials[slot]=ticket->inner.serial;
                owner->trial_states[slot]=1;
            }
#endif
        }
    }
    NdisReleaseSpinLock(&owner->lock);
    return status;
}
NDIS_STATUS KvpRxRetirementStage(KVP_RX_RETIREMENT_LAB *owner, const UCHAR *frame,
    ULONG length, KVP_RX_RETIREMENT_TICKET *ticket)
{
    return KvpRxRetirementStageImpl(owner,frame,length,ticket
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
        ,NULL
#endif
        );
}
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
NDIS_STATUS KvpRxRetirementStageTrial(KVP_RX_RETIREMENT_LAB *owner, const UCHAR *frame,
    ULONG length, KVP_TRIAL_EFFECT_LAB *effect, KVP_RX_RETIREMENT_TICKET *ticket)
{
    if (!effect) return NDIS_STATUS_INVALID_DATA;
    return KvpRxRetirementStageImpl(owner,frame,length,ticket,effect);
}
#endif
NDIS_STATUS KvpRxRetirementCommit(KVP_RX_RETIREMENT_LAB *owner,
    const KVP_RX_RETIREMENT_TICKET *ticket,
    const KVP_RX_RETIREMENT_WORKER_TICKET *worker)
{
    NDIS_STATUS status = NDIS_STATUS_NOT_ACCEPTED;
    KVP_INSTANCE_ENTRY_LAB *check = NULL;
    int finish = 0;
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
    KVP_TRIAL_EFFECT_LAB *discarded=NULL;
#endif
    if (!owner || !ticket || ticket->owner != owner) return NDIS_STATUS_INVALID_DATA;
    NdisAcquireSpinLock(&owner->lock);
    if (ticket->incarnation == owner->incarnation &&
        ticket->inner.slot < KVP_RX_DETACHED_CAPACITY &&
        owner->pending_serials[ticket->inner.slot] == ticket->inner.serial && ticket->inner.serial) {
        owner->pending_serials[ticket->inner.slot] = 0;
        --owner->pending_stages;
        if (owner->phase == KVP_RX_RETIRE_LIVE && KvpRxRetirementWorkerMatchesLocked(owner, worker)) {
            check = KvpRxRetirementAcquireCurrent(owner);
            if (check && check == worker->instance)
                status = KvpRxDetachedCommit(&owner->queue, &ticket->inner);
            if (check) KvpInstanceRelease(check);
        }
        if (status != NDIS_STATUS_SUCCESS)
            (VOID)KvpRxDetachedDiscard(&owner->queue, &ticket->inner);
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
        if (status!=NDIS_STATUS_SUCCESS) discarded=KvpRxTrialDetachLocked(owner,ticket->inner.slot,ticket->inner.serial);
        else if (owner->trial_effects[ticket->inner.slot]) owner->trial_states[ticket->inner.slot]=2;
#endif
        finish = KvpRxRetirementTryFinishLocked(owner);
    }
    NdisReleaseSpinLock(&owner->lock);
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
    if (KvpRxTrialFreeEffect(discarded)!=NDIS_STATUS_SUCCESS) return NDIS_STATUS_FAILURE;
#endif
    if (finish) KvpRxRetirementFinish(owner);
    return status;
}
static NDIS_STATUS KvpRxRetirementTakeImpl(KVP_RX_RETIREMENT_LAB *owner, UCHAR *destination,
    ULONG capacity, ULONG *length, const KVP_RX_RETIREMENT_WORKER_TICKET *worker,
    KVP_RX_RETIREMENT_TICKET *ticket
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
    ,KVP_TRIAL_EFFECT_LAB **effect, const KVP_RX_RETIREMENT_TICKET *expected
#endif
    )
{
    NDIS_STATUS status = NDIS_STATUS_NOT_ACCEPTED;
    KVP_INSTANCE_ENTRY_LAB *check = NULL;
    if (!owner || !ticket || !length) return NDIS_STATUS_INVALID_DATA;
    *length = 0;
    NdisAcquireSpinLock(&owner->lock);
    if (owner->phase == KVP_RX_RETIRE_LIVE && KvpRxRetirementWorkerMatchesLocked(owner, worker)) {
        check = KvpRxRetirementAcquireCurrent(owner);
        if (check && check == worker->instance) {
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
            if(expected) {
                if(expected->owner==owner && expected->incarnation==owner->incarnation)
                    status=KvpRxDetachedTakeExpected(&owner->queue,&expected->inner,destination,capacity,length,&ticket->inner);
            } else
#endif
            status = KvpRxDetachedTake(&owner->queue, destination, capacity, length, &ticket->inner);
        }
        if (check) KvpInstanceRelease(check);
    }
    if (status == NDIS_STATUS_SUCCESS) {
        ticket->owner = owner; ticket->incarnation = owner->incarnation;
        owner->effect_worker_slots[ticket->inner.slot] = worker->slot;
        owner->effect_worker_serials[ticket->inner.slot] = worker->serial;
        ++owner->worker_effects[worker->slot];
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
        if (effect) *effect=KvpRxTrialDetachLocked(owner,ticket->inner.slot,ticket->inner.serial);
        else if (owner->trial_effects[ticket->inner.slot]) owner->trial_states[ticket->inner.slot]=3;
#endif
    }
    NdisReleaseSpinLock(&owner->lock);
    return status;
}
NDIS_STATUS KvpRxRetirementTake(KVP_RX_RETIREMENT_LAB *owner, UCHAR *destination,
    ULONG capacity, ULONG *length, const KVP_RX_RETIREMENT_WORKER_TICKET *worker, KVP_RX_RETIREMENT_TICKET *ticket)
{
    return KvpRxRetirementTakeImpl(owner,destination,capacity,length,worker,ticket
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
        ,NULL,NULL
#endif
        );
}
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
NDIS_STATUS KvpRxRetirementTakeTrial(KVP_RX_RETIREMENT_LAB *owner, UCHAR *destination,
    ULONG capacity, ULONG *length, const KVP_RX_RETIREMENT_WORKER_TICKET *worker,
    const KVP_RX_RETIREMENT_TICKET *expected, KVP_RX_RETIREMENT_TICKET *ticket, KVP_TRIAL_EFFECT_LAB **effect)
{
    if (!effect || !expected) return NDIS_STATUS_INVALID_DATA;
    *effect=NULL;
    return KvpRxRetirementTakeImpl(owner,destination,capacity,length,worker,ticket,effect,expected);
}
#endif
NDIS_STATUS KvpRxRetirementDiscard(KVP_RX_RETIREMENT_LAB *owner,
    const KVP_RX_RETIREMENT_TICKET *ticket)
{
    NDIS_STATUS status = NDIS_STATUS_NOT_ACCEPTED;
    int finish = 0;
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
    KVP_TRIAL_EFFECT_LAB *discarded=NULL;
#endif
    if (!owner || !ticket || ticket->owner != owner) return NDIS_STATUS_INVALID_DATA;
    NdisAcquireSpinLock(&owner->lock);
    if (ticket->incarnation == owner->incarnation &&
        ticket->inner.slot < KVP_RX_DETACHED_CAPACITY &&
        owner->pending_serials[ticket->inner.slot] == ticket->inner.serial && ticket->inner.serial) {
        owner->pending_serials[ticket->inner.slot] = 0;
        --owner->pending_stages;
        if (owner->phase == KVP_RX_RETIRE_LIVE)
            status = KvpRxDetachedDiscard(&owner->queue, &ticket->inner);
        else status = NDIS_STATUS_SUCCESS; /* Stop already wiped the copy. */
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
        discarded=KvpRxTrialDetachLocked(owner,ticket->inner.slot,ticket->inner.serial);
#endif
        finish = KvpRxRetirementTryFinishLocked(owner);
    }
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
    else if(ticket->incarnation==owner->incarnation && ticket->inner.slot<KVP_RX_DETACHED_CAPACITY &&
        owner->trial_states[ticket->inner.slot]==2 && owner->trial_serials[ticket->inner.slot]==ticket->inner.serial) {
        status=KvpRxDetachedDiscard(&owner->queue,&ticket->inner);
        if(status==NDIS_STATUS_SUCCESS) {
            discarded=KvpRxTrialDetachLocked(owner,ticket->inner.slot,ticket->inner.serial);
            finish=KvpRxRetirementTryFinishLocked(owner);
        }
    }
#endif
    NdisReleaseSpinLock(&owner->lock);
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
    if (KvpRxTrialFreeEffect(discarded)!=NDIS_STATUS_SUCCESS) return NDIS_STATUS_FAILURE;
#endif
    if (finish) KvpRxRetirementFinish(owner);
    return status;
}
NDIS_STATUS KvpRxRetirementWorkerAcquire(KVP_RX_RETIREMENT_LAB *owner,
    KVP_RX_RETIREMENT_WORKER_TICKET *ticket)
{
    NDIS_STATUS status = NDIS_STATUS_NOT_ACCEPTED;
    ULONG i;
    KVP_INSTANCE_ENTRY_LAB *entry;
    if (!owner || !ticket) return NDIS_STATUS_INVALID_DATA;
    NdisAcquireSpinLock(&owner->lock);
    if (owner->phase == KVP_RX_RETIRE_LIVE && owner->next_worker_serial != 0) {
        status = NDIS_STATUS_RESOURCES;
        for (i = 0; i < KVP_RX_DETACHED_CAPACITY; ++i) {
            if (owner->worker_serials[i]) continue;
            entry = KvpRxRetirementAcquireCurrent(owner);
            if (!entry) { status = NDIS_STATUS_NOT_ACCEPTED; break; }
            ticket->owner = owner; ticket->incarnation = owner->incarnation;
            ticket->slot = i; ticket->serial = owner->next_worker_serial++;
            ticket->instance = entry;
            owner->worker_serials[i] = ticket->serial;
            owner->worker_entries[i] = entry;
            ++owner->worker_refs;
            status = NDIS_STATUS_SUCCESS;
            break;
        }
    }
    NdisReleaseSpinLock(&owner->lock);
    return status;
}
NDIS_STATUS KvpRxRetirementWorkerTransferToSubmit(KVP_RX_RETIREMENT_LAB *owner,
    const KVP_RX_RETIREMENT_WORKER_TICKET *old_ticket,
    KVP_RX_RETIREMENT_WORKER_TICKET *submitted_ticket)
{
    NDIS_STATUS status = NDIS_STATUS_NOT_ACCEPTED;
    if (!owner || !old_ticket || !submitted_ticket || old_ticket == submitted_ticket ||
        old_ticket->owner != owner || old_ticket->slot >= KVP_RX_DETACHED_CAPACITY ||
        !old_ticket->serial)
        return NDIS_STATUS_INVALID_DATA;
    NdisAcquireSpinLock(&owner->lock);
    if (KvpRxRetirementWorkerMatchesLocked(owner, old_ticket) &&
        !owner->worker_effects[old_ticket->slot]) {
        if (owner->phase != KVP_RX_RETIRE_LIVE) status = NDIS_STATUS_PAUSED;
        else if (owner->next_worker_serial == 0) status = NDIS_STATUS_RESOURCES;
        else {
            *submitted_ticket = *old_ticket;
            submitted_ticket->serial = owner->next_worker_serial++;
            owner->worker_serials[old_ticket->slot] = submitted_ticket->serial;
            status = NDIS_STATUS_SUCCESS;
        }
    }
    NdisReleaseSpinLock(&owner->lock);
    return status;
}
NDIS_STATUS KvpRxRetirementWorkerRelease(KVP_RX_RETIREMENT_LAB *owner,
    const KVP_RX_RETIREMENT_WORKER_TICKET *ticket)
{
    NDIS_STATUS status = NDIS_STATUS_NOT_ACCEPTED;
    int finish = 0;
    KVP_INSTANCE_ENTRY_LAB *entry = NULL;
    if (!owner || !ticket || ticket->owner != owner ||
        ticket->slot >= KVP_RX_DETACHED_CAPACITY || !ticket->serial)
        return NDIS_STATUS_INVALID_DATA;
    NdisAcquireSpinLock(&owner->lock);
    if (ticket->incarnation == owner->incarnation &&
        owner->worker_serials[ticket->slot] == ticket->serial &&
        owner->worker_entries[ticket->slot] == ticket->instance && !owner->worker_effects[ticket->slot]) {
        entry = owner->worker_entries[ticket->slot];
        owner->worker_entries[ticket->slot] = NULL;
        owner->worker_serials[ticket->slot] = 0;
        --owner->worker_refs;
        status = NDIS_STATUS_SUCCESS;
        finish = KvpRxRetirementTryFinishLocked(owner);
    }
    NdisReleaseSpinLock(&owner->lock);
    if (finish) KvpRxRetirementFinish(owner);
    if (entry) KvpInstanceRelease(entry); /* no owner access after pin release */
    return status;
}
VOID KvpRxRetirementSeal(KVP_RX_RETIREMENT_LAB *owner)
{
    int finish = 0;
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
    KVP_TRIAL_EFFECT_LAB *discarded[KVP_RX_DETACHED_CAPACITY]={0};
    ULONG i; int released=1;
#endif
    NdisAcquireSpinLock(&owner->lock);
    if (owner->phase == KVP_RX_RETIRE_LIVE) {
        owner->phase = KVP_RX_RETIRE_SEALED;
        (VOID)KvpRxDetachedStop(&owner->queue);
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
        for(i=0;i<KVP_RX_DETACHED_CAPACITY;++i)
            if(owner->trial_states[i]==2) discarded[i]=KvpRxTrialDetachLocked(owner,i,owner->trial_serials[i]);
#endif
        finish = KvpRxRetirementTryFinishLocked(owner);
    }
    NdisReleaseSpinLock(&owner->lock);
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
    for(i=0;i<KVP_RX_DETACHED_CAPACITY;++i)
        if(KvpRxTrialFreeEffect(discarded[i])!=NDIS_STATUS_SUCCESS) released=0;
    if(!released) return; /* FINALIZING/quarantined instead of premature free */
#endif
    if (finish) KvpRxRetirementFinish(owner);
}
NDIS_STATUS KvpRxRetirementRelease(KVP_RX_RETIREMENT_LAB *owner,
    const KVP_RX_RETIREMENT_TICKET *ticket)
{
    int finish = 0;
    NDIS_STATUS status;
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
    KVP_TRIAL_EFFECT_LAB *discarded=NULL;
#endif
    if (!owner || !ticket || ticket->owner != owner) return NDIS_STATUS_INVALID_DATA;
    NdisAcquireSpinLock(&owner->lock);
    status = ticket->incarnation == owner->incarnation
        ? KvpRxDetachedRelease(&owner->queue, &ticket->inner) : NDIS_STATUS_NOT_ACCEPTED;
    if (status == NDIS_STATUS_SUCCESS) {
        ULONG effect_slot = ticket->inner.slot;
        ULONG worker_slot = owner->effect_worker_slots[effect_slot];
        /* Only this module mutates these fields while holding owner->lock. */
        if (worker_slot < KVP_RX_DETACHED_CAPACITY &&
            owner->worker_serials[worker_slot] == owner->effect_worker_serials[effect_slot] &&
            owner->worker_effects[worker_slot])
            --owner->worker_effects[worker_slot];
        owner->effect_worker_serials[effect_slot] = 0;
        owner->effect_worker_slots[effect_slot] = 0;
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
        discarded=KvpRxTrialDetachLocked(owner,effect_slot,ticket->inner.serial);
#endif
        finish = KvpRxRetirementTryFinishLocked(owner);
    }
    NdisReleaseSpinLock(&owner->lock);
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
    if (KvpRxTrialFreeEffect(discarded)!=NDIS_STATUS_SUCCESS) return NDIS_STATUS_FAILURE;
#endif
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
