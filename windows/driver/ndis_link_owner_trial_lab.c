/* LAB_ONLY timer/indication experiment; never wired to live admission. */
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
    UNREFERENCED_PARAMETER(a); UNREFERENCED_PARAMETER(b); UNREFERENCED_PARAMETER(c);
    NdisAcquireSpinLock(&owner->lock);
    if (owner->indicating) { NdisReleaseSpinLock(&owner->lock); return; }
    owner->indicating = 1;
    for (;;) {
        now = KvpLinkOwnerNow();
        if (owner->active && (now < owner->last_time || now >= owner->deadline)) owner->active = 0;
        owner->last_time = now;
        target = owner->active && !owner->stopped;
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
    ULONG64 now, epoch = 0;
    NdisAcquireSpinLock(&owner->lock);
    now = KvpLinkOwnerNow();
    if (!owner->stopped && !owner->active && !owner->indicated && !owner->indicating &&
        owner->epoch != ~(ULONG64)0 && now >= owner->last_time && deadline > now) {
        epoch = ++owner->epoch;
        owner->deadline = deadline; owner->last_time = now; owner->active = 1;
    }
    NdisReleaseSpinLock(&owner->lock);
    return epoch;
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

int KvpLinkOwnerTrialResume(KVP_LINK_OWNER_TRIAL_LAB *owner)
{
    int resumed = 0;
    NdisAcquireSpinLock(&owner->lock);
    if (!owner->removed && owner->stopped && !owner->active &&
        !owner->indicating && !owner->indicated && !owner->force_disconnect) {
        owner->stopped = 0;
        resumed = 1;
    }
    NdisReleaseSpinLock(&owner->lock);
    return resumed;
}

VOID KvpLinkOwnerTrialRemove(KVP_LINK_OWNER_TRIAL_LAB *owner)
{
    NdisAcquireSpinLock(&owner->lock);
    owner->removed = 1; owner->stopped = 1; owner->active = 0;
    owner->force_disconnect = 1;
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
