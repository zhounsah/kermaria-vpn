/* LAB_ONLY timer owned by the trial miniport; admission is hard-denied. */
#include "ndis_link_owner_trial_lab.h"
#include "ndis_link_lab.h"
#define KVP_LINK_TIMER_TAG 'tLvK'
#define KVP_LINK_POLL_MS 10

static ULONG64 KvpLinkOwnerNow(VOID)
{
    ULONG64 qpc;
    return KeQueryInterruptTimePrecise(&qpc);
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
    UNREFERENCED_PARAMETER(a); UNREFERENCED_PARAMETER(b); UNREFERENCED_PARAMETER(c);
    NdisAcquireSpinLock(&owner->lock);
    if (owner->indicating) { NdisReleaseSpinLock(&owner->lock); return; }
    owner->indicating = 1;
    for (;;) {
        now = KvpLinkOwnerNow();
        if (owner->active && (now < owner->last_time || now >= owner->deadline)) owner->active = 0;
        owner->last_time = now;
        target = owner->active && !owner->stopped;
        /* A revoked/expired link cannot announce disconnected while an RX
         * indication admitted under that link is still executing. */
        if (!target && owner->rx_effects) break;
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
        !owner->rx_effects && owner->pause_drained) {
        drained = owner->pause_drained; drained_context = owner->pause_context;
        owner->pause_drained = NULL; owner->pause_context = NULL;
    }
    NdisReleaseSpinLock(&owner->lock);
    if (drained) drained(drained_context); /* no owner access after callback */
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
    if (owner->active && !owner->stopped && epoch && epoch == owner->epoch &&
        previous_deadline == owner->deadline && now >= owner->last_time &&
        now < owner->deadline && deadline > owner->deadline) {
        owner->last_time = now; owner->deadline = deadline; accepted = 1;
    } else if (owner->active && (now < owner->last_time || now >= owner->deadline)) owner->active = 0;
    NdisReleaseSpinLock(&owner->lock);
    return accepted;
}

VOID KvpLinkOwnerTrialStop(KVP_LINK_OWNER_TRIAL_LAB *owner)
{
    NdisAcquireSpinLock(&owner->lock);
    owner->stopped = 1; owner->active = 0;
    NdisReleaseSpinLock(&owner->lock);
}

VOID KvpLinkOwnerTrialSessionRevoked(KVP_LINK_OWNER_TRIAL_LAB *owner)
{
    NdisAcquireSpinLock(&owner->lock);
    owner->active = 0;
    NdisReleaseSpinLock(&owner->lock);
}

BOOLEAN KvpLinkOwnerTrialRxBegin(KVP_LINK_OWNER_TRIAL_LAB *owner)
{
    ULONG64 now;
    BOOLEAN accepted = FALSE;
    if (!owner) return FALSE;
    NdisAcquireSpinLock(&owner->lock);
    now = KvpLinkOwnerNow();
    if (owner->active && (now < owner->last_time || now >= owner->deadline)) owner->active = 0;
    if (owner->active && !owner->stopped && !owner->removed && owner->rx_effects != ~(ULONG)0) {
        ++owner->rx_effects; owner->last_time = now; accepted = (BOOLEAN)1;
    }
    NdisReleaseSpinLock(&owner->lock);
    return accepted;
}
VOID KvpLinkOwnerTrialRxEnd(KVP_LINK_OWNER_TRIAL_LAB *owner)
{
    NdisAcquireSpinLock(&owner->lock);
    if (owner->rx_effects) --owner->rx_effects;
    NdisReleaseSpinLock(&owner->lock);
    /* The periodic timer performs any deferred indication and Pause callback. */
}

BOOLEAN KvpLinkOwnerTrialRevocationDrained(KVP_LINK_OWNER_TRIAL_LAB *owner)
{
    BOOLEAN drained;
    NdisAcquireSpinLock(&owner->lock);
    drained = (BOOLEAN)(!owner->active && !owner->indicating && !owner->indicated &&
                        !owner->force_disconnect && !owner->rx_effects);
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
    owner->stopped = 1; owner->active = 0;
    pending = owner->indicating || owner->indicated || owner->force_disconnect || owner->rx_effects;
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
        !owner->rx_effects && !owner->pause_drained) {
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
    owner->removed = 1; owner->stopped = 1; owner->active = 0;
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
