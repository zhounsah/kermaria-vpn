/* LAB_ONLY: control-only dispatch; no transport, NBL or NDIS lifecycle integration. */
#include "kvp_session_state_lab.h"
#include "ndis_queue_lab.h"
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
static NDIS_STATUS KvpDataCandidateAssociate(KVP_SESSION_STATE_LAB *state);
static VOID KvpDataCandidateForget(KVP_SESSION_STATE_LAB *state);
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
static NDIS_STATUS KvpSessionStateRenewPrepared(KVP_SESSION_STATE_LAB *state,
    const UCHAR nonce[16], ULONG64 prior_deadline, ULONG64 ttl, ULONG64 *deadline);
#endif
#endif
/* Caller already owns operations rundown. Never reacquire it after setting
 * REVOKED: a concurrent drain may have closed new acquisitions and be waiting
 * for this very reference. Invalidation must finish before releasing it. */
static NDIS_STATUS KvpSessionStateRevokeReserved(KVP_SESSION_STATE_LAB *state)
{
    NdisAcquireSpinLock(&state->lock); state->phase = KVP_SESSION_REVOKED; NdisReleaseSpinLock(&state->lock);
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
    KvpDataCandidateUnpublish(state);
#endif
    return KvpSessionLeaseRevoke(&state->lease);
}
NDIS_STATUS KvpSessionStateInitialize(KVP_SESSION_STATE_LAB *state, KVP_FILE_BINDING_LAB *file)
{
    NDIS_STATUS status;
    /* ExInitializeRundownProtection requires <= APC_LEVEL; this control path
     * initializes at PASSIVE_LEVEL and deliberately refuses higher IRQL. */
    if (!state || !file || KeGetCurrentIrql() != PASSIVE_LEVEL) return NDIS_STATUS_INVALID_DATA;
    NdisZeroMemory(state,sizeof(*state));
    status = KvpSessionLeaseInitialize(&state->lease,file);
    if (status != NDIS_STATUS_SUCCESS) return status;
    NdisAllocateSpinLock(&state->lock);
    ExInitializeRundownProtection(&state->operations);
    state->phase = KVP_SESSION_NEW;
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
    status = KvpDataCandidateAssociate(state);
    if (status != NDIS_STATUS_SUCCESS) {
        (VOID)KvpSessionLeaseRevoke(&state->lease);
        KvpSessionLeaseDestroy(&state->lease);
        NdisFreeSpinLock(&state->lock);
        return status;
    }
#endif
    return NDIS_STATUS_SUCCESS;
}
NDIS_STATUS KvpSessionStateActivate(KVP_SESSION_STATE_LAB *state,
    const UCHAR id[16], const UCHAR mac[6], ULONG64 luid, ULONG64 generation,
    const UCHAR organization[16], const UCHAR nonce[16], ULONG64 ttl, ULONG64 *deadline)
{
    NDIS_STATUS status;
    int accepted = 0;
    if (!state || !deadline || KeGetCurrentIrql() > DISPATCH_LEVEL) return NDIS_STATUS_INVALID_DATA;
    *deadline = 0;
    if (!ExAcquireRundownProtection(&state->operations)) return NDIS_STATUS_NOT_ACCEPTED;
    NdisAcquireSpinLock(&state->lock);
    if (state->phase == KVP_SESSION_NEW) { state->phase = KVP_SESSION_ACTIVATING; accepted = 1; }
    NdisReleaseSpinLock(&state->lock);
    if (!accepted) { ExReleaseRundownProtection(&state->operations); return NDIS_STATUS_NOT_ACCEPTED; }
    status = KvpSessionLeaseAdmit(&state->lease,id,mac,luid,generation,organization,nonce,ttl,deadline);
    NdisAcquireSpinLock(&state->lock);
    if (state->phase == KVP_SESSION_ACTIVATING && status == NDIS_STATUS_SUCCESS)
        state->phase = KVP_SESSION_ACTIVE;
    else { state->phase = KVP_SESSION_REVOKED; status = NDIS_STATUS_NOT_ACCEPTED; *deadline = 0; }
    NdisReleaseSpinLock(&state->lock);
    if (status != NDIS_STATUS_SUCCESS) (VOID)KvpSessionLeaseRevoke(&state->lease);
    ExReleaseRundownProtection(&state->operations);
    return status;
}
NDIS_STATUS KvpSessionStateRenew(KVP_SESSION_STATE_LAB *state,
    const UCHAR nonce[16], ULONG64 prior_deadline, ULONG64 ttl, ULONG64 *deadline)
{
    NDIS_STATUS status = NDIS_STATUS_NOT_ACCEPTED;
    int active;
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE && defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
    int renew_prepared = 0;
#endif
    if (!state || !deadline || KeGetCurrentIrql() > DISPATCH_LEVEL) return NDIS_STATUS_INVALID_DATA;
    *deadline = 0;
    if (!ExAcquireRundownProtection(&state->operations)) return status;
    NdisAcquireSpinLock(&state->lock);
    active = state->phase == KVP_SESSION_ACTIVE;
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE && defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
    if (active && state->trial_preparation_number) {
        /* Route to the common commit after releasing state.lock. The actual
         * binding and all identities are revalidated under the outer locks. */
        renew_prepared = 1; active = 0;
    } else if (active && state->trial_renewing) active = 0;
    else if (active) state->trial_renewing = 1;
#endif
    NdisReleaseSpinLock(&state->lock);
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE && defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
    if (renew_prepared) status = KvpSessionStateRenewPrepared(state,nonce,prior_deadline,ttl,deadline);
#endif
    if (active) {
        status = KvpSessionLeaseRenew(&state->lease,nonce,prior_deadline,ttl,deadline);
        if (status != NDIS_STATUS_SUCCESS) {
            KVP_SESSION_SNAPSHOT_LAB snapshot;
            if (KvpSessionLeaseInspect(&state->lease,&snapshot) != NDIS_STATUS_SUCCESS)
                (VOID)KvpSessionStateRevokeReserved(state);
        }
        NdisAcquireSpinLock(&state->lock);
        if (state->phase != KVP_SESSION_ACTIVE) { status = NDIS_STATUS_NOT_ACCEPTED; *deadline = 0; }
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE && defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
        state->trial_renewing = 0;
#endif
        NdisReleaseSpinLock(&state->lock);
    }
    ExReleaseRundownProtection(&state->operations);
    return status;
}
NDIS_STATUS KvpSessionStateReserve(KVP_SESSION_STATE_LAB *state,
    KVP_SESSION_RESERVATION_LAB *reservation)
{
    KVP_SESSION_SNAPSHOT_LAB snapshot;
    KVP_INSTANCE_ENTRY_LAB *entry;
    ULONG64 now, qpc;
    int admitted = 0, regressed = 0, recheck = 0;
    if (!state || !reservation || KeGetCurrentIrql() > DISPATCH_LEVEL) return NDIS_STATUS_INVALID_DATA;
    NdisZeroMemory(reservation,sizeof(*reservation));
    if (!ExAcquireRundownProtection(&state->operations)) return NDIS_STATUS_NOT_ACCEPTED;
    if (KvpSessionLeaseInspect(&state->lease,&snapshot) != NDIS_STATUS_SUCCESS) {
        (VOID)KvpSessionStateRevoke(state);
        ExReleaseRundownProtection(&state->operations);
        return NDIS_STATUS_NOT_ACCEPTED;
    }
    entry = KvpFileBindingAcquire(state->lease.file);
    if (!entry) {
        (VOID)KvpSessionStateRevoke(state);
        ExReleaseRundownProtection(&state->operations);
        return NDIS_STATUS_NOT_ACCEPTED;
    }
    NdisAcquireSpinLock(&state->lock);
    now = KeQueryInterruptTimePrecise(&qpc);
    if (state->phase == KVP_SESSION_ACTIVE && now >= snapshot.observed_time && now < snapshot.deadline &&
        entry->luid == snapshot.luid && entry->generation == snapshot.instance_generation) {
        reservation->session = state; reservation->instance = entry; admitted = 1;
    } else if (state->phase == KVP_SESSION_ACTIVE && now < snapshot.observed_time) {
        state->phase = KVP_SESSION_REVOKED; regressed = 1;
    } else if (state->phase == KVP_SESSION_ACTIVE && now >= snapshot.deadline) {
        /* A concurrent renewal may have extended the sampled deadline. */
        recheck = 1;
    }
    NdisReleaseSpinLock(&state->lock);
    if (!admitted) {
        /* A failed clock recheck must close publication and the trial owner,
         * not just seal the lease and leave a stale published session. */
        if (regressed) (VOID)KvpSessionStateRevokeReserved(state);
        if (recheck && KvpSessionLeaseInspect(&state->lease,&snapshot) != NDIS_STATUS_SUCCESS)
            (VOID)KvpSessionStateRevoke(state);
        KvpFileBindingRelease(state->lease.file,entry);
        ExReleaseRundownProtection(&state->operations);
        return NDIS_STATUS_NOT_ACCEPTED;
    }
    return NDIS_STATUS_SUCCESS;
}
VOID KvpSessionStateRelease(KVP_SESSION_RESERVATION_LAB *reservation)
{
    KVP_SESSION_STATE_LAB *state = reservation->session;
    KVP_INSTANCE_ENTRY_LAB *entry = reservation->instance;
    reservation->session = NULL; reservation->instance = NULL;
    KvpFileBindingRelease(state->lease.file,entry);
    ExReleaseRundownProtection(&state->operations);
}
NDIS_STATUS KvpSessionStateRevoke(KVP_SESSION_STATE_LAB *state)
{
    NDIS_STATUS status;
    if (!state || KeGetCurrentIrql() > DISPATCH_LEVEL) return NDIS_STATUS_INVALID_DATA;
    if (!ExAcquireRundownProtection(&state->operations)) return NDIS_STATUS_NOT_ACCEPTED;
    status = KvpSessionStateRevokeReserved(state);
    ExReleaseRundownProtection(&state->operations);
    return status;
}
static NDIS_STATUS KvpSessionStateDrainInternal(KVP_SESSION_STATE_LAB *state, KVP_NDIS_QUEUE *queue)
{
    int admitted = 0;
    if (!state || KeGetCurrentIrql() != PASSIVE_LEVEL) return NDIS_STATUS_INVALID_DATA;
    NdisAcquireSpinLock(&state->lock);
    if (state->phase == KVP_SESSION_REVOKED && !state->drain_started) { state->drain_started = 1; admitted = 1; }
    NdisReleaseSpinLock(&state->lock);
    if (!admitted) return NDIS_STATUS_NOT_ACCEPTED;
    ExWaitForRundownProtectionRelease(&state->operations);
    if (queue) KvpNdisQueueClear(queue);
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
    /* Remove the obsolete session association before the exclusive claim can
     * be released. For control-only drain, the caller still holds that claim
     * until its independent queue purge succeeds. A new claimant can then
     * associate without waiting for the old FILE_OBJECT's eventual CLOSE. */
    KvpDataCandidateForget(state);
#endif
    NdisAcquireSpinLock(&state->lock); state->drained = 1; NdisReleaseSpinLock(&state->lock);
    return NDIS_STATUS_SUCCESS;
}
NDIS_STATUS KvpSessionStateDrainAndPurge(KVP_SESSION_STATE_LAB *state, KVP_NDIS_QUEUE *queue)
{
    if (!queue) return NDIS_STATUS_INVALID_DATA;
    return KvpSessionStateDrainInternal(state,queue);
}
NDIS_STATUS KvpSessionStateDrainControlOnly(KVP_SESSION_STATE_LAB *state)
{
    return KvpSessionStateDrainInternal(state,NULL);
}
VOID KvpSessionStateDestroy(KVP_SESSION_STATE_LAB *state)
{
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
    KvpDataCandidateForget(state);
#endif
    KvpSessionLeaseDestroy(&state->lease);
    NdisFreeSpinLock(&state->lock);
}

#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
static NDIS_STATUS KvpDataCandidateAssociate(KVP_SESSION_STATE_LAB *state)
{
    KVP_INSTANCE_ENTRY_LAB *entry;
    KVP_INSTANCE_REGISTRY_LAB *registry;
    NDIS_STATUS status = NDIS_STATUS_NOT_ACCEPTED;
    entry = KvpFileBindingAcquire(state->lease.file);
    if (!entry) return status;
    registry = entry->candidate_registry;
    if (registry != NULL) {
        NdisAcquireSpinLock(&registry->lock);
        if (entry->published && !entry->candidate_paused && !entry->candidate_epoch_exhausted &&
            entry->candidate_claim_epoch == entry->candidate_epoch && !entry->candidate_owner &&
            entry->claimant == state->lease.file) {
            entry->candidate_owner = state;
            status = NDIS_STATUS_SUCCESS;
        }
        NdisReleaseSpinLock(&registry->lock);
    }
    KvpFileBindingRelease(state->lease.file, entry);
    return status;
}
static VOID KvpDataCandidateForget(KVP_SESSION_STATE_LAB *state)
{
    KVP_INSTANCE_REGISTRY_LAB *registry;
    ULONG i;
    if (!state || !state->lease.file || !(registry = state->lease.file->registry)) return;
    NdisAcquireSpinLock(&registry->lock);
    for (i = 0; i < KVP_INSTANCE_REGISTRY_CAPACITY; ++i) {
        KVP_INSTANCE_ENTRY_LAB *entry = registry->entries[i];
        if (entry && entry->candidate_owner == state) {
            entry->candidate_session = NULL;
            entry->candidate_owner = NULL;
            break;
        }
    }
    NdisReleaseSpinLock(&registry->lock);
}
NDIS_STATUS KvpDataCandidatePublish(KVP_SESSION_STATE_LAB *state)
{
    KVP_SESSION_RESERVATION_LAB reservation;
    KVP_INSTANCE_ENTRY_LAB *entry;
    KVP_INSTANCE_REGISTRY_LAB *registry;
    NDIS_STATUS status = NDIS_STATUS_NOT_ACCEPTED;
    if (!state || KeGetCurrentIrql() > DISPATCH_LEVEL) return NDIS_STATUS_INVALID_DATA;
    if (KvpSessionStateReserve(state, &reservation) != NDIS_STATUS_SUCCESS) return status;
    entry = reservation.instance;
    registry = entry->candidate_registry;
    if (registry != NULL) {
        KVP_FILE_BINDING_LAB *file = state->lease.file;
        /* Same order as binding transfer: binding -> registry -> session. */
        NdisAcquireSpinLock(&file->lock);
        NdisAcquireSpinLock(&registry->lock);
        NdisAcquireSpinLock(&state->lock);
        if (!file->closed && entry->published && !entry->candidate_paused && !entry->candidate_epoch_exhausted &&
            entry->candidate_claim_epoch == entry->candidate_epoch && entry->candidate_owner == state &&
            entry->candidate_session == NULL &&
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
            !entry->trial_revocation_session &&
#endif
            entry->claimant == file->candidate_claimant &&
            entry->candidate_claim_generation == file->candidate_claim_generation &&
            state->phase == KVP_SESSION_ACTIVE) {
            entry->candidate_session = state;
            status = NDIS_STATUS_SUCCESS;
        }
        NdisReleaseSpinLock(&state->lock);
        NdisReleaseSpinLock(&registry->lock);
        NdisReleaseSpinLock(&file->lock);
    }
    KvpSessionStateRelease(&reservation);
    return status;
}
/* Registry lock held; session is an opaque identity, not a caller reference.
 * Invalidating the exact publication is shared by Stop and terminal readiness
 * observations. No indication, wait or rundown acquisition occurs here. */
static VOID KvpDataCandidateUnpublishEntryLocked(KVP_INSTANCE_ENTRY_LAB *entry, PVOID session)
{
    if (!session || entry->candidate_session != session) return;
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
    if (!entry->trial_revocation_session) {
        entry->trial_revocation_session = session;
        entry->trial_revocation_claim_generation = entry->candidate_claim_generation;
    }
    if (entry->published) KvpDriverTrialSessionRevoked(entry);
#endif
    entry->candidate_session = NULL;
}
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
static VOID KvpTrialTupleLocked(KVP_SESSION_STATE_LAB *state, KVP_INSTANCE_ENTRY_LAB *entry,
    KVP_LINK_TUPLE_TRIAL_LAB *tuple)
{
    NdisZeroMemory(tuple,sizeof(*tuple));
    tuple->file_token=state->lease.file; tuple->session_token=state; tuple->claimant=entry->claimant;
    tuple->claim_generation=entry->candidate_claim_generation; tuple->luid=entry->luid;
    tuple->instance_generation=entry->generation; tuple->availability_epoch=entry->candidate_epoch;
    tuple->deadline=state->lease.session.deadline; tuple->observed_time=state->lease.last_time;
    tuple->attested_flags=KVP_LINK_ATTESTED_FLAGS_TRIAL;
    NdisMoveMemory(tuple->lease_nonce,state->lease.session.nonce,16);
    NdisMoveMemory(tuple->kvp3_session_id,state->trial_kvp3_session_id,16);
}
static BOOLEAN KvpTrialPublishedLocked(KVP_SESSION_STATE_LAB *state, KVP_INSTANCE_ENTRY_LAB *entry)
{
    return (BOOLEAN)(entry->published && !entry->candidate_paused && !entry->candidate_epoch_exhausted &&
        entry->candidate_epoch && entry->candidate_claim_epoch==entry->candidate_epoch &&
        !entry->trial_revocation_session && entry->candidate_session==state && entry->candidate_owner==state &&
        entry->claimant && state->phase==KVP_SESSION_ACTIVE && !state->drain_started &&
        state->trial_preparation_number && !state->trial_renewing);
}
BOOLEAN KvpDataCandidateEffectAcquireTrial(KVP_SESSION_STATE_LAB *state,
    KVP_INSTANCE_ENTRY_LAB *entry, ULONG kind, KVP_TRIAL_EFFECT_LAB *effect)
{
    KVP_FILE_BINDING_LAB *file;
    KVP_INSTANCE_REGISTRY_LAB *registry;
    KVP_INSTANCE_ENTRY_LAB *pin;
    KVP_LINK_TUPLE_TRIAL_LAB tuple;
    BOOLEAN accepted=FALSE,terminal=FALSE;
    if (!state || !entry || !effect || effect->release_owner || effect->instance || effect->resources ||
        effect->miniport || effect->number || effect->link.owner_address || effect->link.owner ||
        KeGetCurrentIrql()>DISPATCH_LEVEL || !(file=state->lease.file) || !(registry=file->registry)) return FALSE;
    pin=KvpInstanceAcquire(registry,entry->luid,entry->generation);
    if (pin!=entry) { if(pin) KvpInstanceRelease(pin); return FALSE; }
    NdisAcquireSpinLock(&file->lock); NdisAcquireSpinLock(&registry->lock); NdisAcquireSpinLock(&state->lock);
    if (!file->closed && file->bound && file->luid==entry->luid && file->generation==entry->generation &&
        entry->candidate_registry==registry && entry->claimant==file->candidate_claimant &&
        entry->candidate_claim_generation==file->candidate_claim_generation && KvpTrialPublishedLocked(state,entry)) {
        if (KvpSessionLeaseCurrentForData(&state->lease,entry)) {
            NdisAcquireSpinLock(&state->lease.lock);
            if (state->lease.active && !state->lease.sealed) {
                KvpTrialTupleLocked(state,entry,&tuple);
                accepted=KvpDriverTrialEffectAcquireLocked(entry,&tuple,state->trial_preparation_number,kind,effect,&terminal);
                NdisZeroMemory(&tuple,sizeof(tuple));
            }
            NdisReleaseSpinLock(&state->lease.lock);
            if(terminal) {
                state->phase=KVP_SESSION_REVOKED; (VOID)KvpSessionLeaseRevoke(&state->lease);
                KvpDataCandidateUnpublishEntryLocked(entry,state);
            }
        } else {
            state->phase=KVP_SESSION_REVOKED; KvpDataCandidateUnpublishEntryLocked(entry,state);
        }
    }
    NdisReleaseSpinLock(&state->lock); NdisReleaseSpinLock(&registry->lock); NdisReleaseSpinLock(&file->lock);
    if (!accepted) KvpInstanceRelease(pin);
    return accepted;
}
BOOLEAN KvpDataCandidateEffectCurrentTrial(KVP_TRIAL_EFFECT_LAB *effect)
{
    KVP_INSTANCE_ENTRY_LAB *entry;
    KVP_INSTANCE_REGISTRY_LAB *registry;
    KVP_SESSION_STATE_LAB *state;
    KVP_LINK_TUPLE_TRIAL_LAB tuple;
    BOOLEAN current=FALSE,terminal=FALSE;
    /* Existing effect owns the pin and remains exclusive through this call.
     * Never acquire/dereference the captured FILE_OBJECT/session after CLOSE.
     * Only dereference the CURRENT registry association while holding its lock;
     * Forget removes it before storage destruction. This is continuation of
     * an existing reservation, not a new admission after binding closure. */
    if (!effect || effect->release_owner!=effect || !(entry=effect->instance) ||
        !(registry=entry->candidate_registry) || KeGetCurrentIrql()>DISPATCH_LEVEL) return FALSE;
    NdisAcquireSpinLock(&registry->lock);
    state=(KVP_SESSION_STATE_LAB *)entry->candidate_session;
    if (state && state==effect->tuple.session_token && entry->candidate_owner==state) {
        NdisAcquireSpinLock(&state->lock);
        if (KvpTrialPublishedLocked(state,entry) && state->lease.file==effect->tuple.file_token &&
            state->trial_preparation_number==effect->number) {
            if (KvpSessionLeaseCurrentForData(&state->lease,entry)) {
                NdisAcquireSpinLock(&state->lease.lock);
                if (state->lease.active && !state->lease.sealed) {
                    KvpTrialTupleLocked(state,entry,&tuple);
                    /* An effect may span a successful extension of the same
                     * lease; never accept a deadline newer than the current one. */
                    if (effect->tuple.deadline && effect->tuple.deadline <= tuple.deadline &&
                        KvpTrialTupleSameIdentity(&tuple,&effect->tuple))
                        current=KvpDriverTrialEffectCurrentLocked(entry,&tuple,effect,&terminal);
                    NdisZeroMemory(&tuple,sizeof(tuple));
                }
                NdisReleaseSpinLock(&state->lease.lock);
                if(terminal) {
                    state->phase=KVP_SESSION_REVOKED; (VOID)KvpSessionLeaseRevoke(&state->lease);
                    KvpDataCandidateUnpublishEntryLocked(entry,state);
                }
            } else {
                state->phase=KVP_SESSION_REVOKED; KvpDataCandidateUnpublishEntryLocked(entry,state);
            }
        }
        NdisReleaseSpinLock(&state->lock);
    }
    NdisReleaseSpinLock(&registry->lock);
    return current;
}
static NDIS_STATUS KvpSessionStateRenewPrepared(KVP_SESSION_STATE_LAB *state,
    const UCHAR nonce[16], ULONG64 prior_deadline, ULONG64 ttl, ULONG64 *deadline)
{
    KVP_FILE_BINDING_LAB *file = state->lease.file;
    KVP_INSTANCE_REGISTRY_LAB *registry;
    KVP_INSTANCE_ENTRY_LAB *entry;
    KVP_LINK_TUPLE_TRIAL_LAB tuple;
    ULONG64 checked = 0;
    BOOLEAN terminal = FALSE;
    NDIS_STATUS status = NDIS_STATUS_NOT_ACCEPTED;
    /* operations rundown is already held by the public entry. Acquire the
     * short file/PnP reservation BEFORE the lock transaction, never inside it. */
    if (!nonce || ttl < KVP_LEASE_MIN_TICKS || ttl > KVP_LEASE_MAX_TICKS) return NDIS_STATUS_INVALID_DATA;
    entry = KvpFileBindingAcquire(file);
    if (!entry) { (VOID)KvpSessionStateRevokeReserved(state); return status; }
    registry = file->registry;
    NdisAcquireSpinLock(&file->lock);
    NdisAcquireSpinLock(&registry->lock);
    NdisAcquireSpinLock(&state->lock);
    if (!file->closed && file->bound && entry->published && entry->candidate_registry == registry &&
        file->luid == entry->luid && file->generation == entry->generation &&
        !entry->candidate_paused && !entry->candidate_epoch_exhausted && entry->candidate_epoch &&
        entry->candidate_claim_epoch == entry->candidate_epoch && !entry->trial_revocation_session &&
        entry->candidate_session == state && entry->candidate_owner == state &&
        entry->claimant == file->candidate_claimant &&
        entry->candidate_claim_generation == file->candidate_claim_generation &&
        state->phase == KVP_SESSION_ACTIVE && !state->drain_started &&
        state->trial_preparation_number && !state->trial_renewing) {
        if (KvpSessionLeaseMatchTrial(&state->lease,entry,nonce,&checked,&terminal)) {
            /* A stale prior deadline is a replay, not a terminal failure.
             * Staging and lease-only renewal are excluded by state.lock and
             * trial_renewing. Inspect/Revoke can still advance the clock or
             * seal under lease.lock; recheck that state before committing. */
            if (checked == prior_deadline) {
                NdisZeroMemory(&tuple,sizeof(tuple));
                tuple.file_token = file; tuple.session_token = state; tuple.claimant = entry->claimant;
                tuple.claim_generation = entry->candidate_claim_generation;
                tuple.luid = entry->luid; tuple.instance_generation = entry->generation;
                tuple.availability_epoch = entry->candidate_epoch; tuple.deadline = checked;
                tuple.attested_flags = KVP_LINK_ATTESTED_FLAGS_TRIAL;
                NdisMoveMemory(tuple.lease_nonce,nonce,16);
                NdisMoveMemory(tuple.kvp3_session_id,state->trial_kvp3_session_id,16);
                NdisAcquireSpinLock(&state->lease.lock);
                tuple.observed_time = state->lease.last_time;
                if (state->lease.active && !state->lease.sealed && state->lease.session.deadline == checked &&
                    KvpDriverTrialRenewPrepared(entry,&tuple,state->trial_preparation_number,ttl,deadline))
                    status = NDIS_STATUS_SUCCESS;
                else terminal = (BOOLEAN)1;
                NdisReleaseSpinLock(&state->lease.lock);
                NdisZeroMemory(&tuple,sizeof(tuple));
            }
        }
    } else terminal = (BOOLEAN)1;
    if (terminal) {
        state->phase = KVP_SESSION_REVOKED;
        (VOID)KvpSessionLeaseRevoke(&state->lease);
        KvpDataCandidateUnpublishEntryLocked(entry,state);
        *deadline = 0;
    }
    NdisReleaseSpinLock(&state->lock);
    NdisReleaseSpinLock(&registry->lock);
    NdisReleaseSpinLock(&file->lock);
    KvpFileBindingRelease(file,entry);
    return status;
}
VOID KvpDataCandidatePollLeaseTrial(KVP_INSTANCE_REGISTRY_LAB *registry,
    KVP_INSTANCE_ENTRY_LAB *entry)
{
    ULONG i;
    if (!registry || !entry || KeGetCurrentIrql() > DISPATCH_LEVEL) return;
    /* Only restrict the CURRENT publication. Forget/Withdraw require this
     * lock before destroying either state or entry. No binding acquisition:
     * a closing file already seals under binding -> registry -> session. */
    NdisAcquireSpinLock(&registry->lock);
    for (i = 0; i < KVP_INSTANCE_REGISTRY_CAPACITY; ++i) {
        if (registry->entries[i] == entry) {
            if (entry->published && entry->candidate_registry == registry &&
                entry->candidate_session && entry->candidate_session == entry->candidate_owner) {
                KVP_SESSION_STATE_LAB *state = (KVP_SESSION_STATE_LAB *)entry->candidate_session;
                NdisAcquireSpinLock(&state->lock);
                if (state->phase != KVP_SESSION_ACTIVE ||
                    !KvpSessionLeaseCurrentForData(&state->lease,entry)) {
                    state->phase = KVP_SESSION_REVOKED;
                    (VOID)KvpSessionLeaseRevoke(&state->lease);
                    KvpDataCandidateUnpublishEntryLocked(entry,state);
                }
                NdisReleaseSpinLock(&state->lock);
            }
            break;
        }
    }
    NdisReleaseSpinLock(&registry->lock);
}
VOID KvpDataCandidateCloseBindingTrialLocked(KVP_FILE_BINDING_LAB *binding)
{
    KVP_INSTANCE_REGISTRY_LAB *registry;
    ULONG i;
    if (!binding || !binding->closed || !binding->bound || !(registry = binding->registry)) return;
    NdisAcquireSpinLock(&registry->lock);
    for (i = 0; i < KVP_INSTANCE_REGISTRY_CAPACITY; ++i) {
        KVP_INSTANCE_ENTRY_LAB *entry = registry->entries[i];
        if (entry && entry->candidate_registry == registry && entry->luid == binding->luid &&
            entry->generation == binding->generation && entry->candidate_owner &&
            entry->claimant == binding->candidate_claimant &&
            entry->candidate_claim_generation == binding->candidate_claim_generation) {
            KVP_SESSION_STATE_LAB *state = (KVP_SESSION_STATE_LAB *)entry->candidate_owner;
            /* candidate_owner cannot be destroyed before Forget takes this
             * registry lock. The enclosing binding lock excludes a late
             * Publish or claim transfer, including during ACTIVATE. */
            if (state->lease.file == binding) {
                NdisAcquireSpinLock(&state->lock);
                state->phase = KVP_SESSION_REVOKED;
                (VOID)KvpSessionLeaseRevoke(&state->lease);
                KvpDataCandidateUnpublishEntryLocked(entry, state);
                NdisReleaseSpinLock(&state->lock);
            }
            break;
        }
    }
    NdisReleaseSpinLock(&registry->lock);
}
#endif
VOID KvpDataCandidateUnpublish(KVP_SESSION_STATE_LAB *state)
{
    KVP_INSTANCE_REGISTRY_LAB *registry;
    ULONG i;
    if (!state || !state->lease.file || !(registry = state->lease.file->registry)) return;
    NdisAcquireSpinLock(&registry->lock);
    for (i = 0; i < KVP_INSTANCE_REGISTRY_CAPACITY; ++i) {
        KVP_INSTANCE_ENTRY_LAB *entry = registry->entries[i];
        if (entry && entry->candidate_session == state) {
            KvpDataCandidateUnpublishEntryLocked(entry, state);
            break;
        }
    }
    NdisReleaseSpinLock(&registry->lock);
}
VOID KvpDataCandidateStopByInstance(KVP_INSTANCE_ENTRY_LAB *instance)
{
    KVP_INSTANCE_REGISTRY_LAB *registry;
    KVP_SESSION_STATE_LAB *state = NULL;
    if (!instance || KeGetCurrentIrql() > DISPATCH_LEVEL ||
        !(registry = instance->candidate_registry)) return;
    NdisAcquireSpinLock(&registry->lock);
    instance->candidate_paused = 1;
    if (instance->candidate_epoch == ~(ULONG64)0) instance->candidate_epoch_exhausted = 1;
    else ++instance->candidate_epoch;
    KvpDataCandidateUnpublishEntryLocked(instance, instance->candidate_session);
    if (instance->candidate_owner != NULL) {
        KVP_SESSION_STATE_LAB *candidate = (KVP_SESSION_STATE_LAB *)instance->candidate_owner;
        if (ExAcquireRundownProtection(&candidate->operations)) {
            /* Publish takes locks in this same order. Mark revoked before
             * dropping registry lock so it cannot publish this lease again. */
            NdisAcquireSpinLock(&candidate->lock);
            candidate->phase = KVP_SESSION_REVOKED;
            NdisReleaseSpinLock(&candidate->lock);
            state = candidate;
        }
    }
    NdisReleaseSpinLock(&registry->lock);
    if (state != NULL) {
        /* Do not acquire operations again: a concurrent drain may already
         * have closed rundown and be waiting for our temporary reference. */
        (VOID)KvpSessionLeaseRevoke(&state->lease);
        ExReleaseRundownProtection(&state->operations);
    }
}
NDIS_STATUS KvpDataCandidateResumeByInstance(KVP_INSTANCE_ENTRY_LAB *instance)
{
    KVP_INSTANCE_REGISTRY_LAB *registry;
    NDIS_STATUS status = NDIS_STATUS_NOT_ACCEPTED;
    if (!instance || KeGetCurrentIrql() > DISPATCH_LEVEL ||
        !(registry = instance->candidate_registry)) return NDIS_STATUS_INVALID_DATA;
    NdisAcquireSpinLock(&registry->lock);
    if (instance->published && instance->candidate_paused && !instance->candidate_epoch_exhausted) {
        instance->candidate_paused = 0;
        status = NDIS_STATUS_SUCCESS;
    }
    NdisReleaseSpinLock(&registry->lock);
    return status;
}
BOOLEAN KvpDataCandidateTxAcquire(KVP_INSTANCE_ENTRY_LAB *instance,
    KVP_SESSION_RESERVATION_LAB *reservation)
{
    KVP_INSTANCE_REGISTRY_LAB *registry;
    KVP_SESSION_STATE_LAB *state = NULL;
    NDIS_STATUS status;
    if (!instance || !reservation || KeGetCurrentIrql() > DISPATCH_LEVEL) return FALSE;
    NdisZeroMemory(reservation, sizeof(*reservation));
    registry = instance->candidate_registry;
    if (!registry) return FALSE;
    NdisAcquireSpinLock(&registry->lock);
    if (instance->published && !instance->candidate_paused && !instance->candidate_epoch_exhausted &&
        instance->candidate_claim_epoch == instance->candidate_epoch && instance->candidate_session != NULL &&
        instance->candidate_owner == instance->candidate_session) {
        KVP_SESSION_STATE_LAB *candidate = (KVP_SESSION_STATE_LAB *)instance->candidate_session;
        if (instance->claimant != NULL &&
            ExAcquireRundownProtection(&candidate->operations)) state = candidate;
    }
    NdisReleaseSpinLock(&registry->lock);
    if (!state) return FALSE;
    /* The temporary rundown reference protects state between registry lookup
     * and acquiring the independent session+PnP reservation. */
    status = KvpSessionStateReserve(state, reservation);
    ExReleaseRundownProtection(&state->operations);
    if (status != NDIS_STATUS_SUCCESS) return FALSE;
    if (reservation->instance == instance) {
        KVP_FILE_BINDING_LAB *file = state->lease.file;
        BOOLEAN current;
        NdisAcquireSpinLock(&file->lock);
        NdisAcquireSpinLock(&registry->lock);
        current = (BOOLEAN)(!file->closed && instance->published && !instance->candidate_paused &&
            !instance->candidate_epoch_exhausted && instance->candidate_claim_epoch == instance->candidate_epoch &&
            instance->candidate_session == state && instance->candidate_owner == state &&
            instance->claimant == file->candidate_claimant &&
            instance->candidate_claim_generation == file->candidate_claim_generation);
        NdisReleaseSpinLock(&registry->lock);
        NdisReleaseSpinLock(&file->lock);
        if (current) return (BOOLEAN)1;
    }
    KvpSessionStateRelease(reservation);
    return FALSE;
}
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
static BOOLEAN KvpDataCandidateObserveReadinessTrial(KVP_SESSION_STATE_LAB *state,
    KVP_INSTANCE_ENTRY_LAB *entry, ULONG64 luid, ULONG64 generation, ULONG64 expected_epoch,
    const UCHAR nonce[16], ULONG64 *epoch, ULONG64 *deadline,
    const UCHAR kvp3_session_id[16], ULONG service_attested_flags, ULONG64 *preparation_number,
    BOOLEAN commit, ULONG64 tx_deadline, ULONG64 rx_deadline)
{
    KVP_FILE_BINDING_LAB *file;
    KVP_INSTANCE_REGISTRY_LAB *registry;
    BOOLEAN matches = FALSE, terminal = FALSE;
    if (!deadline || !epoch || deadline == epoch) return FALSE;
    *deadline = 0; *epoch = 0;
    if (preparation_number) *preparation_number = 0;
    if ((preparation_number && !kvp3_session_id) || (!preparation_number && kvp3_session_id) ||
        (commit && !preparation_number)) return FALSE;
    if (preparation_number ? service_attested_flags != KVP_LINK_ATTESTED_FLAGS_TRIAL : service_attested_flags != 0)
        return FALSE;
    if (!state || !entry || !nonce || !luid || !generation ||
        KeGetCurrentIrql() > DISPATCH_LEVEL || !(file = state->lease.file) ||
        !(registry = file->registry)) return FALSE;
    /* Same lock order as publication/claim transfer. All three are held while
     * lease lock is sampled, so Stop, Revoke and Cleanup cannot produce a
     * mixed observation. The caller retains independent session/PnP pins. */
    NdisAcquireSpinLock(&file->lock);
    NdisAcquireSpinLock(&registry->lock);
    NdisAcquireSpinLock(&state->lock);
    if (!file->closed && file->bound && file->luid == luid && file->generation == generation &&
        entry->candidate_registry == registry && entry->published && entry->luid == luid &&
        entry->generation == generation && !entry->candidate_paused && !entry->candidate_epoch_exhausted &&
        entry->candidate_epoch && (!expected_epoch || entry->candidate_epoch == expected_epoch) &&
        entry->candidate_claim_epoch == entry->candidate_epoch && !entry->trial_revocation_session &&
        entry->candidate_session == state && entry->candidate_owner == state &&
        entry->claimant == file->candidate_claimant &&
        entry->candidate_claim_generation == file->candidate_claim_generation &&
        state->phase == KVP_SESSION_ACTIVE && !state->drain_started &&
        (!preparation_number || !state->trial_renewing)) {
        matches = KvpSessionLeaseMatchTrial(&state->lease,entry,nonce,deadline,&terminal);
        if (terminal) {
            /* The caller's existing session/PnP reservation survives concurrent
             * rundown closure. Do not reacquire rundown or recursively lock
             * the registry here. Seal the same publication before unlocking. */
            state->phase = KVP_SESSION_REVOKED;
            KvpDataCandidateUnpublishEntryLocked(entry, state);
        } else if (matches) {
            *epoch = entry->candidate_epoch;
            if (preparation_number) {
                KVP_LINK_TUPLE_TRIAL_LAB tuple;
                NdisZeroMemory(&tuple,sizeof(tuple));
                tuple.file_token = file; tuple.session_token = state; tuple.claimant = entry->claimant;
                tuple.claim_generation = entry->candidate_claim_generation;
                tuple.luid = entry->luid; tuple.instance_generation = entry->generation;
                tuple.availability_epoch = *epoch; tuple.deadline = *deadline;
                tuple.attested_flags = service_attested_flags; /* broker assertion, not kernel QUIC verification */
                NdisMoveMemory(tuple.lease_nonce,nonce,16);
                NdisMoveMemory(tuple.kvp3_session_id,kvp3_session_id,16);
                /* state.lock and trial_renewing exclude a lease-only renewal
                 * through its entire operation, including its binding lookup.
                 * Keep lease locked through staging and record the barrier
                 * before releasing state.lock. No joint renewal is claimed. */
                NdisAcquireSpinLock(&state->lease.lock);
                if (state->lease.active && !state->lease.sealed &&
                    state->lease.session.deadline == tuple.deadline) {
                    tuple.observed_time = state->lease.last_time;
                    *preparation_number = KvpDriverTrialPrepareLinkOwner(entry,&tuple);
                    if (*preparation_number) {
                        state->trial_preparation_number = *preparation_number;
                        NdisMoveMemory(state->trial_kvp3_session_id,kvp3_session_id,16);
                        if (commit && KvpDriverTrialCommitPrepared(entry,&tuple,*preparation_number,
                                tx_deadline,rx_deadline) != *preparation_number)
                            *preparation_number = 0;
                    }
                }
                NdisReleaseSpinLock(&state->lease.lock);
                matches = (BOOLEAN)(*preparation_number != 0);
                if (!matches) { *epoch = 0; *deadline = 0; }
                NdisZeroMemory(&tuple,sizeof(tuple));
            }
        }
    }
    NdisReleaseSpinLock(&state->lock);
    NdisReleaseSpinLock(&registry->lock);
    NdisReleaseSpinLock(&file->lock);
    return matches;
}
BOOLEAN KvpDataCandidateMatchReadinessTrial(KVP_SESSION_STATE_LAB *state,
    KVP_INSTANCE_ENTRY_LAB *entry, ULONG64 luid, ULONG64 generation, ULONG64 epoch,
    const UCHAR nonce[16], ULONG64 *deadline)
{
    ULONG64 observed_epoch = 0;
    if (deadline) *deadline = 0;
    if (!epoch) return FALSE; /* zero is reserved for internal query semantics */
    return KvpDataCandidateObserveReadinessTrial(state,entry,luid,generation,epoch,
        nonce,&observed_epoch,deadline,NULL,0,NULL,FALSE,0,0);
}
BOOLEAN KvpDataCandidateQueryReadinessTrial(KVP_SESSION_STATE_LAB *state,
    KVP_INSTANCE_ENTRY_LAB *entry, const UCHAR nonce[16], ULONG64 *epoch, ULONG64 *deadline)
{
    if (!entry) {
        if (epoch) *epoch = 0;
        if (deadline) *deadline = 0;
        return FALSE;
    }
    return KvpDataCandidateObserveReadinessTrial(state,entry,entry->luid,entry->generation,0,
        nonce,epoch,deadline,NULL,0,NULL,FALSE,0,0);
}
BOOLEAN KvpDataCandidatePrepareReadinessTrial(KVP_SESSION_STATE_LAB *state,
    KVP_INSTANCE_ENTRY_LAB *entry, ULONG64 luid, ULONG64 generation, ULONG64 epoch,
    const UCHAR nonce[16], const UCHAR kvp3_session_id[16], ULONG service_attested_flags, ULONG64 *preparation_number,
    ULONG64 *deadline)
{
    ULONG64 observed_epoch = 0;
    if (deadline) *deadline = 0;
    if (preparation_number) *preparation_number = 0;
    if (!epoch || !kvp3_session_id || !preparation_number || preparation_number == deadline) return FALSE;
    return KvpDataCandidateObserveReadinessTrial(state,entry,luid,generation,epoch,
        nonce,&observed_epoch,deadline,kvp3_session_id,service_attested_flags,preparation_number,FALSE,0,0);
}
BOOLEAN KvpDataCandidateCommitReadinessTrial(KVP_SESSION_STATE_LAB *state,
    KVP_INSTANCE_ENTRY_LAB *entry, ULONG64 luid, ULONG64 generation, ULONG64 epoch,
    const UCHAR nonce[16], const UCHAR kvp3_session_id[16], ULONG service_attested_flags,
    ULONG64 tx_deadline, ULONG64 rx_deadline,
    ULONG64 *admission_number, ULONG64 *deadline)
{
    ULONG64 observed_epoch=0;
    if (deadline) *deadline=0;
    if (admission_number) *admission_number=0;
    if (!epoch || !kvp3_session_id || !admission_number || admission_number==deadline) return FALSE;
    return KvpDataCandidateObserveReadinessTrial(state,entry,luid,generation,epoch,
        nonce,&observed_epoch,deadline,kvp3_session_id,service_attested_flags,admission_number,
        (BOOLEAN)1,tx_deadline,rx_deadline);
}
#endif
VOID KvpDataCandidateTxRelease(KVP_SESSION_RESERVATION_LAB *reservation)
{
    KvpSessionStateRelease(reservation);
}
#endif
