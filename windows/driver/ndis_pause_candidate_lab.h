#ifndef KVP_NDIS_PAUSE_CANDIDATE_LAB_H
#define KVP_NDIS_PAUSE_CANDIDATE_LAB_H
#include "ndis_lifecycle_lab.h"
#include "kvp_instance_registry_lab.h"

/* LAB_ONLY candidate, compiled but not called by the miniport. NDIS documents
 * no Halt during Pausing and requires NdisMPauseComplete for PENDING. It does
 * not expose here a proven hook confirming the return of MiniportPause. The
 * observed-return signal below is a TEST HARNESS ASSUMPTION, not a kernel
 * guarantee. Do not connect this candidate to MiniportPause or enable RX. */
typedef enum _KVP_PAUSE_CANDIDATE_PHASE_LAB {
    KVP_PAUSE_CANDIDATE_IDLE, KVP_PAUSE_CANDIDATE_STARTING,
    KVP_PAUSE_CANDIDATE_PENDING, KVP_PAUSE_CANDIDATE_TAKEN,
    KVP_PAUSE_CANDIDATE_SYNC, KVP_PAUSE_CANDIDATE_FAILED
} KVP_PAUSE_CANDIDATE_PHASE_LAB;
typedef struct _KVP_PAUSE_CANDIDATE_LAB {
    NDIS_SPIN_LOCK lock;
    KVP_INSTANCE_REGISTRY_LAB *registry;
    KVP_LIFECYCLE *lifecycle;
    KVP_INSTANCE_ENTRY_LAB *reference;
    NDIS_HANDLE miniport;
    ULONG64 luid, generation;
    KVP_PAUSE_CANDIDATE_PHASE_LAB phase;
    int drained, pending_observed;
} KVP_PAUSE_CANDIDATE_LAB;
NDIS_STATUS KvpPauseCandidateInitialize(KVP_PAUSE_CANDIDATE_LAB *candidate,
    KVP_INSTANCE_REGISTRY_LAB *registry, KVP_LIFECYCLE *lifecycle,
    ULONG64 luid, ULONG64 generation, NDIS_HANDLE miniport);
/* One shot. SUCCESS means no active work, PENDING means a reference is held.
 * FAILURE is a model error and must not be returned from a real MiniportPause. */
NDIS_STATUS KvpPauseCandidateBegin(KVP_PAUSE_CANDIDATE_LAB *candidate);
/* MarkDrained only after the final lifecycle release returned 1. A stale signal
 * is not an NDIS guarantee. MarkPendingObserved may only be asserted by a test
 * after Begin has returned PENDING; no actual kernel producer is established. */
VOID KvpPauseCandidateMarkDrained(KVP_PAUSE_CANDIDATE_LAB *candidate);
VOID KvpPauseCandidateMarkPendingObserved(KVP_PAUSE_CANDIDATE_LAB *candidate);
/* Exactly one completion is selected after both signals. Before calling this,
 * every other candidate entrant must be quiescent, and the caller must hold no
 * separate reference that a reentrant Halt might wait for. This unproven
 * external precondition is essential: TryComplete must not race destruction.
 * It releases its held reference just before NdisMPauseComplete, relying on
 * NDIS Pausing to keep the handle valid until that call. No candidate, adapter
 * or lifecycle access occurs after the NDIS call, which may reenter Halt. */
int KvpPauseCandidateTryComplete(KVP_PAUSE_CANDIDATE_LAB *candidate);
/* Only after synchronous SUCCESS or completion return and external quiescence.
 * A FAILED pending candidate deliberately retains its reference; it has no
 * safe recovery/teardown implementation and cannot be connected in this state. */
VOID KvpPauseCandidateDestroy(KVP_PAUSE_CANDIDATE_LAB *candidate);
#endif
