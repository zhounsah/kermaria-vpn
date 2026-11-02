#ifndef KVP_NDIS_DATA_CANDIDATE_LAB_H
#define KVP_NDIS_DATA_CANDIDATE_LAB_H
#include "kvp_instance_registry_lab.h"
#include "ndis_resources_lab.h"
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
#include "kvp_session_state_lab.h"
#endif

/* LAB_ONLY candidate interface. A caller MUST already own a PnP reference and
 * independently hold session/file rundown; no input pointer comes from user
 * mode. Even in a candidate build the resolver is currently hard-deny because
 * Pause/Halt, service rundown and a usable TX consumer are not verified.
 * Enqueue success alone is not tunnel delivery. No link state is changed. */
typedef struct _KVP_ADAPTER_DATA_VIEW_LAB {
    KVP_ADAPTER_RESOURCES *resources;
    NDIS_HANDLE miniport;
    UCHAR instance_id[16], mac[6];
    ULONG64 luid, generation;
} KVP_ADAPTER_DATA_VIEW_LAB;
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
/* Requires a caller-held live PnP reference; kernel-only snapshot. */
BOOLEAN KvpDriverResolvePinnedAdapterTrialLab(KVP_INSTANCE_ENTRY_LAB *instance,
    KVP_ADAPTER_DATA_VIEW_LAB *view);
/* RX worker holds its exact instance pin across Begin/End. */
BOOLEAN KvpDriverTrialRxEffectBegin(KVP_INSTANCE_ENTRY_LAB *instance);
VOID KvpDriverTrialRxEffectEnd(KVP_INSTANCE_ENTRY_LAB *instance);
#endif
BOOLEAN KvpAdapterCandidateResolve(KVP_INSTANCE_ENTRY_LAB *instance,
    KVP_ADAPTER_DATA_VIEW_LAB *view);
/* Control-only cleanup; caller owns a PnP reference for the entire call,
 * has stopped/drained old-session producers and retains the exclusive claim
 * until return. The callee cannot prove reference ownership. A stale caller
 * must never purge after relinquishing the claim to another session. */
NDIS_STATUS KvpAdapterCandidatePurge(KVP_INSTANCE_ENTRY_LAB *instance);
/* Candidate RX lifetime, never called by the real dispatcher while resolver
 * is hard-deny. Callers supply an already acquired, trusted session/PnP
 * reservation and retain it until the indication has returned. Each caller
 * owns a zero-initialized reference; Acquire refuses to overwrite a live one. */
typedef struct _KVP_ADAPTER_RX_REF_LAB {
    KVP_INSTANCE_ENTRY_LAB *instance;
    PVOID adapter;
    KVP_ADAPTER_RESOURCES *resources;
    NDIS_HANDLE miniport;
} KVP_ADAPTER_RX_REF_LAB;
typedef struct _KVP_ADAPTER_PAUSE_TICKET_LAB {
    NDIS_HANDLE miniport;
    PVOID owner_address;
} KVP_ADAPTER_PAUSE_TICKET_LAB;
/* Detached worker admission. Caller already owns a PnP pin on this exact
 * entry, keeps it through WorkFinish, and owns a separate retirement-worker
 * ticket. WorkAcquire counts the queued item before enqueue; WorkFinish must
 * be its last adapter access and may hand out a Pause ticket. Neither helper
 * owns the pin or a FILE_OBJECT/session reference. The resolver still denies
 * all real calls and the queueing/rollback protocol is not wired. */
typedef struct _KVP_ADAPTER_WORK_REF_LAB {
    PVOID owner_address;
    PVOID adapter;
    KVP_ADAPTER_RESOURCES *resources;
    NDIS_HANDLE miniport;
} KVP_ADAPTER_WORK_REF_LAB;
BOOLEAN KvpAdapterCandidateWorkAcquire(KVP_INSTANCE_ENTRY_LAB *pinned,
    KVP_ADAPTER_WORK_REF_LAB *reference);
NDIS_STATUS KvpAdapterCandidateWorkFinish(KVP_ADAPTER_WORK_REF_LAB *reference,
    KVP_ADAPTER_PAUSE_TICKET_LAB *ticket);
BOOLEAN KvpAdapterCandidateRxAcquire(KVP_SESSION_RESERVATION_LAB *session,
    KVP_ADAPTER_RX_REF_LAB *reference);
/* After the indication returns, transfers an optional one-shot completion
 * handle into an initially zeroed ticket and releases this RX reference. An
 * invalid or repeated Finish leaves an existing ticket unchanged. The output
 * must be independent of reference and remain private until this function returns;
 * publishing it earlier could complete Pause before the queue is purged.
 * It does NOT complete Pause. NDIS Pausing must keep the handle live until
 * PauseComplete. */
NDIS_STATUS KvpAdapterCandidateRxFinish(KVP_ADAPTER_RX_REF_LAB *reference,
    KVP_ADAPTER_PAUSE_TICKET_LAB *ticket);
/* Only after the caller has released session, FILE_OBJECT and dispatch rundown
 * and completed the IRP, invoke on an independent live ticket. The ticket has
 * unique, noncopyable ownership: concurrent invocations on the same object
 * claim the handle at most once; a structural copy is refused by its owner
 * address. This guards accidental copies, not a malicious kernel caller.
 * Ticket storage must remain valid until all callers return. No IRP or
 * adapter memory may be used after completion. CLEANUP/Halt reentrancy from
 * the indication or IoCompleteRequest remains unproven; do not wire this. */
VOID KvpAdapterCandidatePauseComplete(KVP_ADAPTER_PAUSE_TICKET_LAB *ticket);
#endif
#endif
