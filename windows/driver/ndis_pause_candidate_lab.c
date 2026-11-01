/* LAB_ONLY; no MiniportPause integration or runtime RX enablement. */
#include "ndis_pause_candidate_lab.h"
#ifdef KVP_PAUSE_TEST_HOOK
/* Test-only scheduler hook; never compiled into the WDK project by default. */
VOID KvpPauseTestBeforeReturn(KVP_PAUSE_CANDIDATE_LAB *candidate, NDIS_STATUS status);
#endif
NDIS_STATUS KvpPauseCandidateInitialize(KVP_PAUSE_CANDIDATE_LAB *candidate,
    KVP_INSTANCE_REGISTRY_LAB *registry, KVP_LIFECYCLE *lifecycle,
    ULONG64 luid, ULONG64 generation, NDIS_HANDLE miniport)
{
    if (!candidate || !registry || !lifecycle || !luid || !generation || !miniport)
        return NDIS_STATUS_INVALID_DATA;
    NdisZeroMemory(candidate,sizeof(*candidate));
    NdisAllocateSpinLock(&candidate->lock);
    candidate->registry=registry; candidate->lifecycle=lifecycle;
    candidate->luid=luid; candidate->generation=generation; candidate->miniport=miniport;
    return NDIS_STATUS_SUCCESS;
}
NDIS_STATUS KvpPauseCandidateBegin(KVP_PAUSE_CANDIDATE_LAB *candidate)
{
    KVP_INSTANCE_ENTRY_LAB *reference;
    NDIS_STATUS status;
    if (!candidate || KeGetCurrentIrql() != PASSIVE_LEVEL) return NDIS_STATUS_INVALID_DATA;
    NdisAcquireSpinLock(&candidate->lock);
    if (candidate->phase != KVP_PAUSE_CANDIDATE_IDLE) {
        NdisReleaseSpinLock(&candidate->lock); return NDIS_STATUS_NOT_ACCEPTED;
    }
    candidate->phase=KVP_PAUSE_CANDIDATE_STARTING;
    NdisReleaseSpinLock(&candidate->lock);
    reference=KvpInstanceAcquire(candidate->registry,candidate->luid,candidate->generation);
    if (!reference) {
        NdisAcquireSpinLock(&candidate->lock); candidate->phase=KVP_PAUSE_CANDIDATE_FAILED;
        NdisReleaseSpinLock(&candidate->lock); return NDIS_STATUS_FAILURE;
    }
    NdisAcquireSpinLock(&candidate->lock); candidate->reference=reference; NdisReleaseSpinLock(&candidate->lock);
    status=KvpLifecyclePause(candidate->lifecycle);
    NdisAcquireSpinLock(&candidate->lock);
    if (status == NDIS_STATUS_PENDING) candidate->phase=KVP_PAUSE_CANDIDATE_PENDING;
    else {
        candidate->phase=status == NDIS_STATUS_SUCCESS ? KVP_PAUSE_CANDIDATE_SYNC : KVP_PAUSE_CANDIDATE_FAILED;
        candidate->reference=NULL;
    }
    NdisReleaseSpinLock(&candidate->lock);
    if (status != NDIS_STATUS_PENDING) KvpInstanceRelease(reference);
#ifdef KVP_PAUSE_TEST_HOOK
    KvpPauseTestBeforeReturn(candidate,status);
#endif
    return status;
}
VOID KvpPauseCandidateMarkDrained(KVP_PAUSE_CANDIDATE_LAB *candidate)
{
    NdisAcquireSpinLock(&candidate->lock);
    if (candidate->phase == KVP_PAUSE_CANDIDATE_STARTING || candidate->phase == KVP_PAUSE_CANDIDATE_PENDING)
        candidate->drained=1;
    NdisReleaseSpinLock(&candidate->lock);
}
VOID KvpPauseCandidateMarkPendingObserved(KVP_PAUSE_CANDIDATE_LAB *candidate)
{
    NdisAcquireSpinLock(&candidate->lock);
    if (candidate->phase == KVP_PAUSE_CANDIDATE_PENDING) candidate->pending_observed=1;
    NdisReleaseSpinLock(&candidate->lock);
}
int KvpPauseCandidateTryComplete(KVP_PAUSE_CANDIDATE_LAB *candidate)
{
    KVP_INSTANCE_ENTRY_LAB *reference = NULL;
    KVP_LIFECYCLE *lifecycle = NULL;
    NDIS_HANDLE miniport = NULL;
    if (!candidate || KeGetCurrentIrql() > DISPATCH_LEVEL) return 0;
    NdisAcquireSpinLock(&candidate->lock);
    if (candidate->phase == KVP_PAUSE_CANDIDATE_PENDING && candidate->drained && candidate->pending_observed) {
        candidate->phase=KVP_PAUSE_CANDIDATE_TAKEN;
        reference=candidate->reference; lifecycle=candidate->lifecycle; miniport=candidate->miniport;
    }
    NdisReleaseSpinLock(&candidate->lock);
    if (!reference) return 0;
    if (KvpLifecycleAcknowledgePause(lifecycle) != NDIS_STATUS_SUCCESS) {
        NdisAcquireSpinLock(&candidate->lock); candidate->phase=KVP_PAUSE_CANDIDATE_FAILED;
        NdisReleaseSpinLock(&candidate->lock); return 0;
    }
    KvpInstanceRelease(reference);
    NdisMPauseComplete(miniport);
    /* NDIS may have reentered Halt and freed candidate/adapter by now. */
    return 1;
}
VOID KvpPauseCandidateDestroy(KVP_PAUSE_CANDIDATE_LAB *candidate)
{
    NdisFreeSpinLock(&candidate->lock);
}
