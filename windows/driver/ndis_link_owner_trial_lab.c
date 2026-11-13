/* LAB_ONLY timer owned by the trial miniport; armed tuple expiry closes data. */
#include "ndis_link_owner_trial_lab.h"
#include "ndis_link_lab.h"
#define KVP_LINK_TIMER_TAG 'tLvK'
#define KVP_LINK_POLL_MS 10

static ULONG64 KvpLinkOwnerNow(VOID)
{
    ULONG64 qpc;
    return KeQueryInterruptTimePrecise(&qpc);
}

static int KvpLinkBytesEqual(const UCHAR *a, const UCHAR *b)
{
    ULONG i; for (i = 0; i < 16; ++i) if (a[i] != b[i]) return 0; return 1;
}
static int KvpLinkBytesNonzero(const UCHAR *a)
{
    ULONG i; UCHAR bits = 0;
    for (i = 0; i < 16; ++i) bits = (UCHAR)(bits | a[i]);
    return bits != 0;
}
static int KvpLinkTupleEqual(const KVP_LINK_TUPLE_TRIAL_LAB *a,
                              const KVP_LINK_TUPLE_TRIAL_LAB *b)
{
    return a->file_token == b->file_token && a->session_token == b->session_token &&
        a->claimant == b->claimant && a->claim_generation == b->claim_generation &&
        a->luid == b->luid && a->instance_generation == b->instance_generation &&
        a->availability_epoch == b->availability_epoch && a->deadline == b->deadline &&
        a->attested_flags == b->attested_flags && KvpLinkBytesEqual(a->lease_nonce,b->lease_nonce) &&
        KvpLinkBytesEqual(a->kvp3_session_id,b->kvp3_session_id);
}
static VOID KvpLinkOwnerCloseLocked(KVP_LINK_OWNER_TRIAL_LAB *owner)
{
    owner->active = 0; owner->tuple_closed = 1;
    owner->pump_tx_deadline = owner->pump_rx_deadline = 0;
}
static VOID KvpLinkOwnerCheckTimeLocked(KVP_LINK_OWNER_TRIAL_LAB *owner, ULONG64 now)
{
    if ((owner->active || (owner->tuple_bound && !owner->tuple_closed)) &&
        (now < owner->last_time || now >= owner->deadline ||
         (owner->tuple_bound && owner->active && (!owner->pump_tx_deadline || !owner->pump_rx_deadline ||
          now >= owner->pump_tx_deadline || now >= owner->pump_rx_deadline))))
        KvpLinkOwnerCloseLocked(owner);
}

ULONG64 KvpLinkOwnerTrialPrepare(KVP_LINK_OWNER_TRIAL_LAB *owner,
    const KVP_LINK_TUPLE_TRIAL_LAB *tuple)
{
    ULONG64 now, number = 0;
    if (!owner || !tuple || !tuple->file_token || !tuple->session_token || !tuple->claimant ||
        !tuple->claim_generation || !tuple->luid || !tuple->instance_generation ||
        !tuple->availability_epoch || tuple->attested_flags != KVP_LINK_ATTESTED_FLAGS_TRIAL ||
        !KvpLinkBytesNonzero(tuple->lease_nonce) || !KvpLinkBytesNonzero(tuple->kvp3_session_id) ||
        KeGetCurrentIrql() > DISPATCH_LEVEL) return 0;
    NdisAcquireSpinLock(&owner->lock);
    now = KvpLinkOwnerNow(); KvpLinkOwnerCheckTimeLocked(owner, now);
    if (owner->stopped || owner->removed || now < owner->last_time ||
        now < tuple->observed_time || now >= tuple->deadline) {
        NdisReleaseSpinLock(&owner->lock); return 0;
    }
    if (owner->tuple_bound && !owner->tuple_closed && KvpLinkTupleEqual(&owner->tuple,tuple)) {
        owner->last_time = now;
        number = owner->admission_number; /* idempotent preparation only */
    } else if (!owner->active && !owner->indicating && !owner->indicated && !owner->force_disconnect &&
        !owner->rx_effects && !owner->tx_effects && !owner->pause_drained && owner->next_admission_number &&
        (!owner->tuple_bound || (owner->tuple_closed &&
            tuple->luid == owner->tuple.luid && tuple->instance_generation == owner->tuple.instance_generation &&
            tuple->availability_epoch >= owner->tuple.availability_epoch &&
            tuple->claim_generation > owner->tuple.claim_generation))) {
        owner->tuple = *tuple; owner->tuple_bound = 1; owner->tuple_closed = 0;
        number = owner->next_admission_number++;
        owner->admission_number = number;
        owner->epoch = tuple->availability_epoch; owner->deadline = tuple->deadline; owner->last_time = now;
        owner->pump_tx_deadline = owner->pump_rx_deadline = 0;
        /* PREPARE leaves the data gate closed until the atomic commit. */
    }
    NdisReleaseSpinLock(&owner->lock);
    return number;
}

ULONG64 KvpLinkOwnerTrialCommitPrepared(KVP_LINK_OWNER_TRIAL_LAB *owner,
    const KVP_LINK_TUPLE_TRIAL_LAB *tuple, ULONG64 number,
    ULONG64 tx_deadline, ULONG64 rx_deadline)
{
    ULONG64 now, admitted = 0;
    if (!owner || !tuple || !number || KeGetCurrentIrql() > DISPATCH_LEVEL) return 0;
    NdisAcquireSpinLock(&owner->lock);
    now = KvpLinkOwnerNow(); KvpLinkOwnerCheckTimeLocked(owner,now);
    if (owner->tuple_bound && !owner->tuple_closed && !owner->stopped && !owner->removed &&
        !owner->pause_drained && !owner->force_disconnect &&
        owner->admission_number == number && owner->epoch == tuple->availability_epoch &&
        owner->deadline == tuple->deadline && KvpLinkTupleEqual(&owner->tuple,tuple) &&
        now >= owner->last_time && now >= tuple->observed_time && now < tuple->deadline &&
        tx_deadline > now && rx_deadline > now &&
        (owner->active || (!owner->indicating && !owner->indicated &&
            !owner->rx_effects && !owner->tx_effects))) {
        /* This is the sole transition from a prepared owner. A duplicate of
         * the exact current transaction returns the same number. */
        owner->active = 1; owner->last_time = now;
        owner->pump_tx_deadline = tx_deadline; owner->pump_rx_deadline = rx_deadline;
        admitted = number;
    }
    NdisReleaseSpinLock(&owner->lock);
    return admitted;
}
BOOLEAN KvpLinkOwnerTrialPumpHeartbeat(KVP_LINK_OWNER_TRIAL_LAB *owner,
    PVOID file_token, PVOID session_token, ULONG64 generation, ULONG64 epoch,
    const UCHAR nonce[16], ULONG direction, ULONG64 deadline)
{
    ULONG64 now;
    BOOLEAN updated = FALSE;
    if (!owner || !file_token || !session_token || !nonce || !generation || !epoch ||
        (direction != 1 && direction != 2) || KeGetCurrentIrql() > DISPATCH_LEVEL) return FALSE;
    NdisAcquireSpinLock(&owner->lock);
    now = KvpLinkOwnerNow(); KvpLinkOwnerCheckTimeLocked(owner,now);
    if (owner->active && !owner->tuple_closed && !owner->stopped && !owner->removed &&
        owner->tuple.file_token == file_token && owner->tuple.session_token == session_token &&
        owner->tuple.instance_generation == generation && owner->tuple.availability_epoch == epoch &&
        KvpLinkBytesEqual(owner->tuple.lease_nonce,nonce) &&
        deadline > now && deadline <= owner->deadline) {
        if (direction == 1) owner->pump_tx_deadline = deadline;
        else owner->pump_rx_deadline = deadline;
        owner->last_time = now; updated = (BOOLEAN)1;
    }
    NdisReleaseSpinLock(&owner->lock);
    return updated;
}

BOOLEAN KvpLinkOwnerTrialRenewPrepared(KVP_LINK_OWNER_TRIAL_LAB *owner,
    const KVP_LINK_TUPLE_TRIAL_LAB *tuple, ULONG64 number, ULONG64 ttl,
    ULONG64 *lease_deadline, ULONG64 *lease_time, ULONG64 *deadline)
{
    ULONG64 now, next; BOOLEAN accepted = FALSE;
    if (!owner || !tuple || !number || !ttl || !lease_deadline || !lease_time || !deadline ||
        deadline == lease_deadline || deadline == lease_time || lease_deadline == lease_time ||
        KeGetCurrentIrql() > DISPATCH_LEVEL) return FALSE;
    NdisAcquireSpinLock(&owner->lock);
    now = KvpLinkOwnerNow(); KvpLinkOwnerCheckTimeLocked(owner,now);
    if (owner->tuple_bound && !owner->tuple_closed &&
        !owner->stopped && !owner->removed && !owner->force_disconnect &&
        owner->admission_number == number && owner->epoch == tuple->availability_epoch &&
        owner->deadline == tuple->deadline && *lease_deadline == tuple->deadline &&
        KvpLinkTupleEqual(&owner->tuple,tuple) && now >= owner->last_time &&
        now >= *lease_time && now >= tuple->observed_time && now < tuple->deadline &&
        now <= ~(ULONG64)0 - ttl && now + ttl > tuple->deadline) {
        next = now + ttl;
        /* Positive commit: no reader protected by either lease.lock or
         * owner.lock can observe a half extension, even after owner unlock. */
        *lease_deadline = next; owner->deadline = next; owner->tuple.deadline = next;
        *lease_time = now; owner->last_time = now; owner->tuple.observed_time = now;
        *deadline = next; accepted = (BOOLEAN)1;
    } else KvpLinkOwnerCloseLocked(owner);
    NdisReleaseSpinLock(&owner->lock);
    return accepted;
}

BOOLEAN KvpLinkOwnerTrialReserveEffect(KVP_LINK_OWNER_TRIAL_LAB *owner,
    const KVP_LINK_TUPLE_TRIAL_LAB *tuple, ULONG64 admission_number,
    ULONG kind, KVP_LINK_EFFECT_REF_TRIAL_LAB *reference)
{
    ULONG slot; ULONG64 now; BOOLEAN accepted = FALSE;
    if (!owner || !tuple || !reference || !admission_number ||
        (kind != KVP_LINK_EFFECT_TX_TRIAL && kind != KVP_LINK_EFFECT_RX_TRIAL) ||
        KeGetCurrentIrql() > DISPATCH_LEVEL) return FALSE;
    NdisAcquireSpinLock(&owner->lock);
    now = KvpLinkOwnerNow(); KvpLinkOwnerCheckTimeLocked(owner,now);
    if (owner->tuple_bound && now < tuple->observed_time) KvpLinkOwnerCloseLocked(owner);
    if (!reference->owner_address && !reference->owner && !reference->admission_number &&
        !reference->serial && !reference->slot && !reference->kind &&
        owner->tuple_bound && !owner->tuple_closed && owner->active && !owner->stopped && !owner->removed &&
        owner->admission_number == admission_number && owner->next_effect_serial &&
        owner->epoch == tuple->availability_epoch && owner->deadline == tuple->deadline &&
        KvpLinkTupleEqual(&owner->tuple,tuple)) {
        for (slot = 0; slot < KVP_LINK_EFFECT_CAPACITY_TRIAL; ++slot) {
            if (owner->effect_serials[slot]) continue;
            reference->owner_address = reference; reference->owner = owner;
            reference->admission_number = admission_number; reference->serial = owner->next_effect_serial++;
            reference->slot = slot; reference->kind = kind;
            owner->effect_addresses[slot] = reference; owner->effect_serials[slot] = reference->serial;
            owner->effect_kinds[slot] = kind;
            if (kind == KVP_LINK_EFFECT_TX_TRIAL) ++owner->tx_effects; else ++owner->rx_effects;
            owner->last_time = now; accepted = (BOOLEAN)1; break;
        }
    }
    NdisReleaseSpinLock(&owner->lock);
    return accepted;
}

NDIS_STATUS KvpLinkOwnerTrialReleaseEffect(KVP_LINK_OWNER_TRIAL_LAB *owner,
    KVP_LINK_EFFECT_REF_TRIAL_LAB *reference)
{
    NDIS_STATUS status = NDIS_STATUS_INVALID_DATA;
    if (!owner || !reference || KeGetCurrentIrql() > DISPATCH_LEVEL) return status;
    NdisAcquireSpinLock(&owner->lock);
    if (reference->owner_address == reference && reference->owner == owner &&
        reference->admission_number == owner->admission_number && reference->serial &&
        reference->slot < KVP_LINK_EFFECT_CAPACITY_TRIAL &&
        owner->effect_addresses[reference->slot] == reference &&
        owner->effect_serials[reference->slot] == reference->serial &&
        owner->effect_kinds[reference->slot] == reference->kind) {
        ULONG slot = reference->slot;
        owner->effect_addresses[slot] = NULL; owner->effect_serials[slot] = 0; owner->effect_kinds[slot] = 0;
        if (reference->kind == KVP_LINK_EFFECT_TX_TRIAL) --owner->tx_effects; else --owner->rx_effects;
        NdisZeroMemory(reference,sizeof(*reference)); status = NDIS_STATUS_SUCCESS;
    }
    NdisReleaseSpinLock(&owner->lock);
    return status;
}

BOOLEAN KvpLinkOwnerTrialEffectCurrent(KVP_LINK_OWNER_TRIAL_LAB *owner,
    const KVP_LINK_TUPLE_TRIAL_LAB *tuple, ULONG64 number,
    const KVP_LINK_EFFECT_REF_TRIAL_LAB *reference)
{
    ULONG64 now; BOOLEAN current = FALSE;
    if (!owner || !tuple || !reference || !number || KeGetCurrentIrql()>DISPATCH_LEVEL) return FALSE;
    NdisAcquireSpinLock(&owner->lock);
    now=KvpLinkOwnerNow(); KvpLinkOwnerCheckTimeLocked(owner,now);
    if (now<tuple->observed_time) KvpLinkOwnerCloseLocked(owner);
    if (owner->active && owner->tuple_bound && !owner->tuple_closed && !owner->stopped && !owner->removed &&
        number==owner->admission_number && KvpLinkTupleEqual(&owner->tuple,tuple) &&
        reference->owner_address==reference && reference->owner==owner && reference->admission_number==number &&
        reference->slot<KVP_LINK_EFFECT_CAPACITY_TRIAL && reference->serial &&
        owner->effect_addresses[reference->slot]==reference && owner->effect_serials[reference->slot]==reference->serial &&
        owner->effect_kinds[reference->slot]==reference->kind) {
        owner->last_time=now; current=(BOOLEAN)1;
    }
    NdisReleaseSpinLock(&owner->lock);
    return current;
}

NDIS_TIMER_FUNCTION KvpLinkOwnerTrialTimer;
_Use_decl_annotations_
VOID KvpLinkOwnerTrialTimer(PVOID a, PVOID context, PVOID b, PVOID c)
{
    KVP_LINK_OWNER_TRIAL_LAB *owner = (KVP_LINK_OWNER_TRIAL_LAB *)context;
    ULONG64 now;
    int target;
    VOID (*drained)(PVOID) = NULL;
    PVOID drained_context = NULL;
    VOID (*observer)(PVOID);
    PVOID observer_context;
    UNREFERENCED_PARAMETER(a); UNREFERENCED_PARAMETER(b); UNREFERENCED_PARAMETER(c);
    NdisAcquireSpinLock(&owner->lock);
    observer = owner->lease_observer; observer_context = owner->lease_context;
    NdisReleaseSpinLock(&owner->lock);
    /* Never call registry/session/lease code from under owner.lock. Caller
     * keeps adapter/context live through periodic cancellation at Destroy. */
    if (observer) observer(observer_context);
    NdisAcquireSpinLock(&owner->lock);
    if (owner->indicating) { NdisReleaseSpinLock(&owner->lock); return; }
    owner->indicating = 1;
    for (;;) {
        now = KvpLinkOwnerNow();
        KvpLinkOwnerCheckTimeLocked(owner,now);
        owner->last_time = now;
        target = owner->active && !owner->stopped && (!owner->tuple_bound || !owner->tuple_closed);
        /* A revoked/expired link cannot announce disconnected while an RX
         * indication admitted under that link is still executing. */
        if (!target && (owner->rx_effects || owner->tx_effects)) break;
        if (target == owner->indicated && (target || !owner->force_disconnect)) break;
        if (!target) owner->force_disconnect = 0;
        owner->indicated = target;
        NdisReleaseSpinLock(&owner->lock);
        /* Only this serialized timer callback indicates. An invalidation that
         * races an indication is observed on the next loop, before release. */
        (VOID)KvpNdisIndicateLinkStateLab(owner->miniport, (BOOLEAN)target);
        NdisAcquireSpinLock(&owner->lock);
    }
    owner->indicating = 0;
    if (owner->stopped && !owner->indicated && !owner->force_disconnect &&
        !owner->rx_effects && !owner->tx_effects && owner->pause_drained) {
        drained = owner->pause_drained; drained_context = owner->pause_context;
        owner->pause_drained = NULL; owner->pause_context = NULL;
    }
    NdisReleaseSpinLock(&owner->lock);
    if (drained) drained(drained_context); /* no owner access after callback */
}

VOID KvpLinkOwnerTrialSetLeaseObserver(KVP_LINK_OWNER_TRIAL_LAB *owner,
    VOID (*observer)(PVOID), PVOID context)
{
    if (!owner || !observer || !context || KeGetCurrentIrql() != PASSIVE_LEVEL) return;
    NdisAcquireSpinLock(&owner->lock);
    if (!owner->lease_observer) {
        owner->lease_context = context; owner->lease_observer = observer;
    }
    NdisReleaseSpinLock(&owner->lock);
}

NDIS_STATUS KvpLinkOwnerTrialInitialize(KVP_LINK_OWNER_TRIAL_LAB *owner, NDIS_HANDLE miniport)
{
    NDIS_TIMER_CHARACTERISTICS characteristics;
    NDIS_STATUS status;
    LARGE_INTEGER due;
    if (!owner || !miniport || KeGetCurrentIrql() != PASSIVE_LEVEL) return NDIS_STATUS_INVALID_DATA;
    NdisZeroMemory(owner, sizeof(*owner));
    NdisAllocateSpinLock(&owner->lock);
    owner->miniport = miniport;
    owner->stopped = 1;
    owner->next_admission_number = 1; owner->next_effect_serial = 1;
    NdisZeroMemory(&characteristics, sizeof(characteristics));
    characteristics.Header.Type = NDIS_OBJECT_TYPE_TIMER_CHARACTERISTICS;
    characteristics.Header.Revision = NDIS_TIMER_CHARACTERISTICS_REVISION_1;
    characteristics.Header.Size = NDIS_SIZEOF_TIMER_CHARACTERISTICS_REVISION_1;
    characteristics.AllocationTag = KVP_LINK_TIMER_TAG;
    characteristics.TimerFunction = KvpLinkOwnerTrialTimer;
    characteristics.FunctionContext = owner;
    status = NdisAllocateTimerObject(miniport, &characteristics, &owner->timer);
    if (status != NDIS_STATUS_SUCCESS) { NdisFreeSpinLock(&owner->lock); return status; }
    due.QuadPart = -(LONGLONG)KVP_LINK_POLL_MS * 10000;
    (VOID)NdisSetTimerObject(owner->timer, due, KVP_LINK_POLL_MS, NULL);
    return NDIS_STATUS_SUCCESS;
}

ULONG64 KvpLinkOwnerTrialAdmit(KVP_LINK_OWNER_TRIAL_LAB *owner, ULONG64 deadline)
{
    /* A bare deadline cannot bind the service SID's attestation to the
     * session/epoch/lease and both pumps. This kernel owner does not verify
     * QUIC. Pause drainage is experimental and not Windows-qualified. */
    UNREFERENCED_PARAMETER(owner);
    UNREFERENCED_PARAMETER(deadline);
    return 0;
}

int KvpLinkOwnerTrialRenew(KVP_LINK_OWNER_TRIAL_LAB *owner, ULONG64 epoch,
                           ULONG64 previous_deadline, ULONG64 deadline)
{
    ULONG64 now; int accepted = 0;
    NdisAcquireSpinLock(&owner->lock);
    now = KvpLinkOwnerNow();
    if (!owner->tuple_bound && owner->active && !owner->stopped && epoch && epoch == owner->epoch &&
        previous_deadline == owner->deadline && now >= owner->last_time &&
        now < owner->deadline && deadline > owner->deadline) {
        owner->last_time = now; owner->deadline = deadline; accepted = 1;
    } else KvpLinkOwnerCheckTimeLocked(owner,now);
    NdisReleaseSpinLock(&owner->lock);
    return accepted;
}

VOID KvpLinkOwnerTrialStop(KVP_LINK_OWNER_TRIAL_LAB *owner)
{
    NdisAcquireSpinLock(&owner->lock);
    owner->stopped = 1; KvpLinkOwnerCloseLocked(owner);
    NdisReleaseSpinLock(&owner->lock);
}

VOID KvpLinkOwnerTrialSessionRevoked(KVP_LINK_OWNER_TRIAL_LAB *owner)
{
    NdisAcquireSpinLock(&owner->lock);
    KvpLinkOwnerCloseLocked(owner);
    NdisReleaseSpinLock(&owner->lock);
}

BOOLEAN KvpLinkOwnerTrialRxBegin(KVP_LINK_OWNER_TRIAL_LAB *owner)
{
    ULONG64 now;
    BOOLEAN accepted = FALSE;
    if (!owner) return FALSE;
    NdisAcquireSpinLock(&owner->lock);
    now = KvpLinkOwnerNow();
    KvpLinkOwnerCheckTimeLocked(owner,now);
    /* A bound tuple must use typed references; the legacy counter is not an
     * alternate data gate for that owner. */
    if (!owner->tuple_bound && owner->active && !owner->stopped && !owner->removed && owner->rx_effects != ~(ULONG)0) {
        ++owner->rx_effects; owner->last_time = now; accepted = (BOOLEAN)1;
    }
    NdisReleaseSpinLock(&owner->lock);
    return accepted;
}
VOID KvpLinkOwnerTrialRxEnd(KVP_LINK_OWNER_TRIAL_LAB *owner)
{
    NdisAcquireSpinLock(&owner->lock);
    if (!owner->tuple_bound && owner->rx_effects) --owner->rx_effects;
    NdisReleaseSpinLock(&owner->lock);
    /* The periodic timer performs any deferred indication and Pause callback. */
}

BOOLEAN KvpLinkOwnerTrialRevocationDrained(KVP_LINK_OWNER_TRIAL_LAB *owner)
{
    BOOLEAN drained;
    NdisAcquireSpinLock(&owner->lock);
    drained = (BOOLEAN)(!owner->active && !owner->indicating && !owner->indicated &&
                        !owner->force_disconnect && !owner->rx_effects && !owner->tx_effects);
    NdisReleaseSpinLock(&owner->lock);
    return drained;
}

int KvpLinkOwnerTrialBeginPause(KVP_LINK_OWNER_TRIAL_LAB *owner,
                                VOID (*drained)(PVOID), PVOID context)
{
    int pending;
    if (!owner || !drained || !context) return -1;
    NdisAcquireSpinLock(&owner->lock);
    if (owner->pause_drained) {
        NdisReleaseSpinLock(&owner->lock);
        return -1;
    }
    owner->stopped = 1; KvpLinkOwnerCloseLocked(owner);
    pending = owner->indicating || owner->indicated || owner->force_disconnect || owner->rx_effects || owner->tx_effects;
    if (pending) { owner->pause_drained = drained; owner->pause_context = context; }
    NdisReleaseSpinLock(&owner->lock);
    return pending;
}

int KvpLinkOwnerTrialResume(KVP_LINK_OWNER_TRIAL_LAB *owner)
{
    int resumed = 0;
    NdisAcquireSpinLock(&owner->lock);
    if (!owner->removed && owner->stopped && !owner->active &&
        !owner->indicating && !owner->indicated && !owner->force_disconnect &&
        !owner->rx_effects && !owner->tx_effects && !owner->pause_drained) {
        owner->stopped = 0;
        resumed = 1;
    }
    NdisReleaseSpinLock(&owner->lock);
    return resumed;
}

VOID KvpLinkOwnerTrialRemove(KVP_LINK_OWNER_TRIAL_LAB *owner)
{
    NdisAcquireSpinLock(&owner->lock);
    /* Once Pause has already stopped a disconnected owner, do not enqueue a
     * fresh indication behind its drain completion. */
    if (!owner->stopped || owner->indicated || owner->indicating)
        owner->force_disconnect = 1;
    owner->removed = 1; owner->stopped = 1; KvpLinkOwnerCloseLocked(owner);
    NdisReleaseSpinLock(&owner->lock);
}

VOID KvpLinkOwnerTrialDestroy(KVP_LINK_OWNER_TRIAL_LAB *owner)
{
    /* Periodic cancellation at PASSIVE_LEVEL flushes queued/running DPCs.
     * Stop is nonblocking; external Pause integration must separately ensure
     * Disconnected has been indicated before allowing a later Halt. */
    KvpLinkOwnerTrialStop(owner);
    (VOID)NdisCancelTimerObject(owner->timer);
    /* External callers are quiescent and periodic DPCs are drained. */
    if (owner->indicated || owner->force_disconnect)
        (VOID)KvpNdisIndicateLinkStateLab(owner->miniport, FALSE);
    NdisFreeTimerObject(owner->timer);
    NdisFreeSpinLock(&owner->lock);
    NdisZeroMemory(owner, sizeof(*owner));
}
