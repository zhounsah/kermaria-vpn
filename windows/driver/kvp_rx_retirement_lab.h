#ifndef KVP_RX_RETIREMENT_LAB_H
#define KVP_RX_RETIREMENT_LAB_H
/* LAB_ONLY retirement and preparatory typed effect propagation. Data gates
 * stay closed; this is not Windows NDIS qualification or an unload barrier. */
#include "kvp_instance_registry_lab.h"
#include "ndis_rx_detached_lab.h"
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
#include "ndis_effect_trial_lab.h"
#endif
#if !defined(KVP_LAB_DATA_CANDIDATE) || !KVP_LAB_DATA_CANDIDATE
#error RX retirement model is restricted to the isolated LAB_ONLY candidate.
#endif
#define KVP_RX_RETIRE_LIVE 1
#define KVP_RX_RETIRE_SEALED 2
#define KVP_RX_RETIRE_FINALIZING 3
#define KVP_RX_RETIRE_DONE 4
#define KVP_RX_RETIRE_PREPARED 5

typedef struct _KVP_RX_RETIREMENT_LAB {
    NDIS_SPIN_LOCK lock;
    KVP_RX_DETACHED_QUEUE queue;
    KVP_INSTANCE_REGISTRY_LAB *registry;
    PVOID claimant;
    ULONG64 luid, generation, incarnation;
    ULONG pending_stages, worker_refs;
    ULONG64 pending_serials[KVP_RX_DETACHED_CAPACITY];
    ULONG64 next_worker_serial, worker_serials[KVP_RX_DETACHED_CAPACITY];
    int require_active_session; /* KVA1 owner; legacy model lacks publication */
    VOID (*on_done)(struct _KVP_RX_RETIREMENT_LAB *, PVOID);
    PVOID done_context;
    int file_detached, destruction_claimed;
    KVP_INSTANCE_ENTRY_LAB *worker_entries[KVP_RX_DETACHED_CAPACITY];
    ULONG worker_effects[KVP_RX_DETACHED_CAPACITY];
    ULONG effect_worker_slots[KVP_RX_DETACHED_CAPACITY];
    ULONG64 effect_worker_serials[KVP_RX_DETACHED_CAPACITY];
    int phase;
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
    KVP_TRIAL_EFFECT_LAB *trial_effects[KVP_RX_DETACHED_CAPACITY];
    ULONG64 trial_serials[KVP_RX_DETACHED_CAPACITY];
    ULONG trial_states[KVP_RX_DETACHED_CAPACITY]; /* staged=1, ready=2, legacy take=3 */
#endif
} KVP_RX_RETIREMENT_LAB;
typedef struct _KVP_RX_RETIREMENT_TICKET {
    KVP_RX_RETIREMENT_LAB *owner;
    ULONG64 incarnation;
    KVP_RX_DETACHED_TICKET inner;
} KVP_RX_RETIREMENT_TICKET;
typedef struct _KVP_RX_RETIREMENT_WORKER_TICKET {
    KVP_RX_RETIREMENT_LAB *owner;
    ULONG64 incarnation, serial;
    ULONG slot;
    KVP_INSTANCE_ENTRY_LAB *instance; /* valid only until successful Release */
} KVP_RX_RETIREMENT_WORKER_TICKET;
/* Caller owns the old exclusive claim, has unpublished its session, has drained
 * all producers outside this queue, and keeps this distinct, uninitialized
 * owner private until Init returns. This unit does not enforce those steps.
 * Init briefly pins the PnP generation for an atomic transfer, then releases
 * that pin. Concurrent transfers from the
 * same old claimant cannot both succeed. The old claimant must stay unique
 * through the transfer; after success the owner itself is the new token. The
 * owner and registry must outlive every method invocation, including late
 * entrants; DONE is not an I/O manager or driver-unload rundown barrier.
 * Ticket incarnations prevent accidental reuse after reinitialization within
 * one registry lifetime, but do not permit dereferencing freed owner storage
 * or callbacks after driver unload. Halt integration is still unproven. */
NDIS_STATUS KvpRxRetirementInitialize(KVP_RX_RETIREMENT_LAB *owner,
    KVP_INSTANCE_REGISTRY_LAB *registry, ULONG64 luid, ULONG64 generation, PVOID old_claimant);
/* Immediately after a successful TransferActiveClaim to this exact owner,
 * initialize its queue without a second transfer or long PnP pin. The caller
 * owns a binding operation and must Seal this owner on every later KVA1 or
 * Publish failure. A concurrent Halt may already have withdrawn the entry;
 * initialization itself therefore does not assert that data can flow. */
NDIS_STATUS KvpRxRetirementInitializeTransferred(KVP_RX_RETIREMENT_LAB *owner,
    KVP_INSTANCE_REGISTRY_LAB *registry, ULONG64 luid, ULONG64 generation,
    ULONG64 claim_generation);
/* KVA1 can prepare all fallible queue/lock state before changing the registry
 * claimant, then adopt the already transferred claim without allocation.
 * DestroyPrepared is valid only if transfer was refused; after transfer the
 * owner must be adopted and retired, never silently discarded. */
NDIS_STATUS KvpRxRetirementPrepareActive(KVP_RX_RETIREMENT_LAB *owner);
NDIS_STATUS KvpRxRetirementAdoptTransferred(KVP_RX_RETIREMENT_LAB *owner,
    KVP_INSTANCE_REGISTRY_LAB *registry, ULONG64 luid, ULONG64 generation,
    ULONG64 claim_generation);
NDIS_STATUS KvpRxRetirementDestroyPrepared(KVP_RX_RETIREMENT_LAB *owner);
/* Before active transfer, install a nonblocking completion callback that
 * frees only owner storage. DetachFile is called exactly once after CLOSE has
 * stopped using the owner; the callback fires once when both DetachFile and
 * DONE have occurred, regardless of their order. Neither path may dereference
 * owner after invoking the callback. External dispatch/worker rundown must
 * exclude stale callers; this is not a driver-unload barrier. */
NDIS_STATUS KvpRxRetirementSetFinalizer(KVP_RX_RETIREMENT_LAB *owner,
    VOID (*on_done)(KVP_RX_RETIREMENT_LAB *, PVOID), PVOID context);
NDIS_STATUS KvpRxRetirementDetachFile(KVP_RX_RETIREMENT_LAB *owner);
/* Fallback if a transferred claim unexpectedly could not be adopted. No
 * stage/worker is possible in PREPARED. Caller has revoked/drained session and
 * purged TX before releasing this claim; owner remains destroyable at DONE. */
NDIS_STATUS KvpRxRetirementAbortPreparedTransferred(KVP_RX_RETIREMENT_LAB *owner,
    KVP_INSTANCE_REGISTRY_LAB *registry, ULONG64 luid, ULONG64 generation);
/* Caller quiesces all entrants and verifies DONE before destruction. */
VOID KvpRxRetirementDestroy(KVP_RX_RETIREMENT_LAB *owner);
NDIS_STATUS KvpRxRetirementStage(KVP_RX_RETIREMENT_LAB *owner, const UCHAR *frame,
    ULONG length, KVP_RX_RETIREMENT_TICKET *ticket);
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
/* On SUCCESS only, transfers this heap-allocated stable effect to the slot.
 * Discard/failed Commit/Seal free it once. TakeTrial transfers it to the worker;
 * that worker releases/frees it after indication, before retirement Release. */
NDIS_STATUS KvpRxRetirementStageTrial(KVP_RX_RETIREMENT_LAB *owner, const UCHAR *frame,
    ULONG length, KVP_TRIAL_EFFECT_LAB *effect, KVP_RX_RETIREMENT_TICKET *ticket);
NDIS_STATUS KvpRxRetirementTakeTrial(KVP_RX_RETIREMENT_LAB *owner, UCHAR *destination,
    ULONG capacity, ULONG *length, const struct _KVP_RX_RETIREMENT_WORKER_TICKET *worker,
    const KVP_RX_RETIREMENT_TICKET *expected, KVP_RX_RETIREMENT_TICKET *ticket, KVP_TRIAL_EFFECT_LAB **effect);
#endif
/* A successful Stage holds the owner until exactly one Commit or Discard,
 * including after Seal. Commit requires the exact live worker ticket and a
 * still-published claim. A failed Commit also ACKs and discards the stage.
 * Dispatch must release file/session/IRP ownership before acquiring worker and
 * committing. Adapter Pause synchronization remains external. */
NDIS_STATUS KvpRxRetirementCommit(KVP_RX_RETIREMENT_LAB *owner,
    const KVP_RX_RETIREMENT_TICKET *ticket,
    const KVP_RX_RETIREMENT_WORKER_TICKET *worker);
NDIS_STATUS KvpRxRetirementDiscard(KVP_RX_RETIREMENT_LAB *owner,
    const KVP_RX_RETIREMENT_TICKET *ticket);
NDIS_STATUS KvpRxRetirementTake(KVP_RX_RETIREMENT_LAB *owner, UCHAR *destination,
    ULONG capacity, ULONG *length, const KVP_RX_RETIREMENT_WORKER_TICKET *worker,
    KVP_RX_RETIREMENT_TICKET *ticket);
/* After IRP completion, acquire before Commit and enqueue while the Stage
 * ticket still protects the owner. The ticket pins the exact claimed instance
 * until Release, or rollback; failure after PnP withdrawal is closed.
 * A worker with active Take effects cannot be released. This pin is not an
 * adapter Pause reservation and is not an unload barrier. */
NDIS_STATUS KvpRxRetirementWorkerAcquire(KVP_RX_RETIREMENT_LAB *owner,
    KVP_RX_RETIREMENT_WORKER_TICKET *ticket);
/* Single-use handoff to Submit. Atomically replaces the worker serial and
 * returns a private successor ticket; all copies of the old ticket become
 * invalid. On PAUSED/RESOURCES the old ticket remains owned by the caller for
 * rollback; NOT_ACCEPTED means it may already belong to another Submit. */
NDIS_STATUS KvpRxRetirementWorkerTransferToSubmit(KVP_RX_RETIREMENT_LAB *owner,
    const KVP_RX_RETIREMENT_WORKER_TICKET *old_ticket,
    KVP_RX_RETIREMENT_WORKER_TICKET *submitted_ticket);
NDIS_STATUS KvpRxRetirementWorkerRelease(KVP_RX_RETIREMENT_LAB *owner,
    const KVP_RX_RETIREMENT_WORKER_TICKET *ticket);
/* Seal is nonblocking. Existing stages, Take reservations and queued workers
 * may finish; their last ACK/Release completes purge-before-claim-release and
 * preserves any per-worker pin until its Release. It is not an adapter
 * Pause/Halt barrier. */
VOID KvpRxRetirementSeal(KVP_RX_RETIREMENT_LAB *owner);
NDIS_STATUS KvpRxRetirementRelease(KVP_RX_RETIREMENT_LAB *owner,
    const KVP_RX_RETIREMENT_TICKET *ticket);
int KvpRxRetirementPhase(KVP_RX_RETIREMENT_LAB *owner);
#endif
