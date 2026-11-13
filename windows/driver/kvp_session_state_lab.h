#ifndef KVP_SESSION_STATE_LAB_H
#define KVP_SESSION_STATE_LAB_H
#include "kvp_session_lease_lab.h"
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE && defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
#include "ndis_link_owner_trial_lab.h"
#include "ndis_effect_trial_lab.h"
#endif
struct _KVP_NDIS_QUEUE;

/* LAB_ONLY: used by control-only lease IOCTLs, never by the data path. The
 * control layer must authenticate the broker on EACH operation and the broker
 * must verify policy and server admission. Nothing here proves those facts.
 * The only live session per adapter is enforced by the file's exclusive PnP
 * claim. Storage, file, queue and registry lifetimes remain caller-owned. */
typedef enum _KVP_SESSION_PHASE_LAB {
    KVP_SESSION_NEW, KVP_SESSION_ACTIVATING, KVP_SESSION_ACTIVE, KVP_SESSION_REVOKED
} KVP_SESSION_PHASE_LAB;
typedef struct _KVP_SESSION_STATE_LAB {
    NDIS_SPIN_LOCK lock;
    EX_RUNDOWN_REF operations;
    KVP_SESSION_LEASE_LAB lease;
    KVP_SESSION_PHASE_LAB phase;
    int drain_started, drained;
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE && defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
    /* state.lock: staging and the control-only renewal must never overlap.
     * Prepared KVR1 uses the joint commit, never the lease-only path.
     * This number is a preparation identity, never admission. */
    ULONG64 trial_preparation_number;
    UCHAR trial_kvp3_session_id[16];
    int trial_renewing;
#endif
} KVP_SESSION_STATE_LAB;
typedef struct _KVP_SESSION_RESERVATION_LAB {
    KVP_SESSION_STATE_LAB *session;
    KVP_INSTANCE_ENTRY_LAB *instance;
} KVP_SESSION_RESERVATION_LAB;

/* PASSIVE_LEVEL: initializes rundown protection and candidate association. */
NDIS_STATUS KvpSessionStateInitialize(KVP_SESSION_STATE_LAB *state, KVP_FILE_BINDING_LAB *file);
NDIS_STATUS KvpSessionStateActivate(KVP_SESSION_STATE_LAB *state,
    const UCHAR id[16], const UCHAR mac[6], ULONG64 luid, ULONG64 generation,
    const UCHAR organization[16], const UCHAR nonce[16], ULONG64 ttl, ULONG64 *deadline);
NDIS_STATUS KvpSessionStateRenew(KVP_SESSION_STATE_LAB *state,
    const UCHAR nonce[16], ULONG64 prior_deadline, ULONG64 ttl, ULONG64 *deadline);
/* Reserves before expiry or revoke, retains the actual PnP instance. Existing
 * reservations may finish after expiration/revoke but must end before drain
 * acknowledges. This is NOT a data permission: atomic RUNNING/Pause admission,
 * broker security, and all producer integration are still unimplemented. */
NDIS_STATUS KvpSessionStateReserve(KVP_SESSION_STATE_LAB *state,
    KVP_SESSION_RESERVATION_LAB *reservation);
VOID KvpSessionStateRelease(KVP_SESSION_RESERVATION_LAB *reservation);
/* Nonblocking and terminal; repeated before drainage is idempotent, after
 * drainage starts it returns NOT_ACCEPTED. Existing reservations remain valid
 * solely for drainage. No indication, queue purge or NDIS completion here. */
NDIS_STATUS KvpSessionStateRevoke(KVP_SESSION_STATE_LAB *state);
/* PASSIVE_LEVEL, exactly once after Revoke. Caller ensures no new producers
 * except tracked reservations, queue stays valid, and blocking cannot reenter
 * NDIS Pause. Waits all reservations/activation/renewal then purges the queue.
 * This model must not be called from NDIS Pause while its safety is unproven. */
NDIS_STATUS KvpSessionStateDrainAndPurge(KVP_SESSION_STATE_LAB *state, struct _KVP_NDIS_QUEUE *queue);
/* Control-only wiring while TX/RX and every producer remain disconnected.
 * Waits once for tracked control operations, without purging any queue. Never
 * use this variant after any data producer or consumer has been connected. */
NDIS_STATUS KvpSessionStateDrainControlOnly(KVP_SESSION_STATE_LAB *state);
/* Only after successful drain and external quiescence of every caller. */
VOID KvpSessionStateDestroy(KVP_SESSION_STATE_LAB *state);

#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
/* Internal only: registry lock held, published entry and current session
 * already matched. No pointer from user mode; adapter is live under lock. */
VOID KvpDriverTrialSessionRevoked(KVP_INSTANCE_ENTRY_LAB *entry);
/* Internal bridge, called under binding/registry/session protection and a
 * session/PnP reservation. The tuple is kernel-derived, never an IOCTL pointer. */
ULONG64 KvpDriverTrialPrepareLinkOwner(KVP_INSTANCE_ENTRY_LAB *entry,
    const KVP_LINK_TUPLE_TRIAL_LAB *tuple);
/* Internal only: same outer transaction and PnP pin as preparation, with
 * lease.lock held. No IOCTL path may call this until recovery is available. */
ULONG64 KvpDriverTrialCommitPrepared(KVP_INSTANCE_ENTRY_LAB *entry,
    const KVP_LINK_TUPLE_TRIAL_LAB *tuple, ULONG64 number,
    ULONG64 tx_deadline, ULONG64 rx_deadline);
BOOLEAN KvpDriverTrialPumpHeartbeat(KVP_INSTANCE_ENTRY_LAB *entry,
    KVP_FILE_BINDING_LAB *file, KVP_SESSION_STATE_LAB *state,
    const UCHAR nonce[16], ULONG direction, ULONG64 deadline);
/* Same protections, additionally lease.lock held through the positive commit.
 * Derives the lease commit storage from the exact kernel session association. */
BOOLEAN KvpDriverTrialRenewPrepared(KVP_INSTANCE_ENTRY_LAB *entry,
    const KVP_LINK_TUPLE_TRIAL_LAB *tuple, ULONG64 number, ULONG64 ttl, ULONG64 *deadline);
/* Caller owns a PnP rundown reference for the entire check. */
BOOLEAN KvpDriverTrialLinkRevocationDrained(KVP_INSTANCE_ENTRY_LAB *entry);
/* Caller holds the FILE_OBJECT operation, session rundown and exact PnP pin.
 * Atomically checks binding, publication, epoch, session and lease. The result
 * is only a snapshot and cannot authorize any later indication or data. */
BOOLEAN KvpDataCandidateMatchReadinessTrial(KVP_SESSION_STATE_LAB *state,
    KVP_INSTANCE_ENTRY_LAB *entry, ULONG64 luid, ULONG64 generation, ULONG64 epoch,
    const UCHAR nonce[16], ULONG64 *deadline);
/* Same caller-held pins and lock transaction as matching. Returns the epoch
 * and lease deadline from one protected observation; distinct output storage.
 * Query and Match terminally unpublish/revoke the exact owner if the bound
 * lease has expired, regressed or become sealed. Wrong live nonce/epoch only
 * denies the request. Neither success is an admission or readiness ACK. */
BOOLEAN KvpDataCandidateQueryReadinessTrial(KVP_SESSION_STATE_LAB *state,
    KVP_INSTANCE_ENTRY_LAB *entry, const UCHAR nonce[16], ULONG64 *epoch, ULONG64 *deadline);
/* Preparation only, NOT wired into KVL1 dispatch or any successful ACK.
 * Same caller pins as Match. The authenticated service supplies only the
 * attested KVP3 ID/nonce/epoch/flags; all lifetime identities come from the kernel.
 * Revalidation and Prepare share the binding/registry/session transaction. */
BOOLEAN KvpDataCandidatePrepareReadinessTrial(KVP_SESSION_STATE_LAB *state,
    KVP_INSTANCE_ENTRY_LAB *entry, ULONG64 luid, ULONG64 generation, ULONG64 epoch,
    const UCHAR nonce[16], const UCHAR kvp3_session_id[16], ULONG service_attested_flags, ULONG64 *preparation_number,
    ULONG64 *deadline);
/* Internal transaction only; not connected to KVL1 until the restart
 * recovery fence and service availability contract are implemented. */
BOOLEAN KvpDataCandidateCommitReadinessTrial(KVP_SESSION_STATE_LAB *state,
    KVP_INSTANCE_ENTRY_LAB *entry, ULONG64 luid, ULONG64 generation, ULONG64 epoch,
    const UCHAR nonce[16], const UCHAR kvp3_session_id[16], ULONG service_attested_flags,
    ULONG64 tx_deadline, ULONG64 rx_deadline,
    ULONG64 *admission_number, ULONG64 *deadline);
/* Internal close barrier: caller owns binding.lock and has set closed=1.
 * Storage is protected by the calling file dispatch and the registry's
 * candidate_owner association, removed under that lock before destruction.
 * Revokes only the exact binding/claim generation before file rundown waits;
 * no new rundown acquisition, blocking operation or NDIS indication. */
VOID KvpDataCandidateCloseBindingTrialLocked(KVP_FILE_BINDING_LAB *binding);
/* Timer-only restriction, never admission. Registry owns both associations
 * until Forget/Withdraw; does not acquire binding or rundown under registry. */
VOID KvpDataCandidatePollLeaseTrial(KVP_INSTANCE_REGISTRY_LAB *registry,
    KVP_INSTANCE_ENTRY_LAB *entry);
#endif
/* LAB_ONLY candidate. No production path publishes a session yet. Publish
 * holds only a protected pointer, never a long-lived PnP reference. Caller
 * owns live state storage, FILE_OBJECT and registry; unpublish/revoke must
 * precede draining or destroying the state. Actual data effects additionally
 * require proven NDIS lifecycle, gate ownership and queue purge. */
NDIS_STATUS KvpDataCandidatePublish(KVP_SESSION_STATE_LAB *state);
VOID KvpDataCandidateUnpublish(KVP_SESSION_STATE_LAB *state);
/* Nonblocking stop for Pause/Halt. Caller owns a live miniport instance and
 * registry through the call. Unpublishes and seals the current session; no
 * waiting, queue purge or PnP reference is performed here. The revoked lease
 * cannot resume after Restart; a new file/session requires fresh admission. */
VOID KvpDataCandidateStopByInstance(KVP_INSTANCE_ENTRY_LAB *instance);
/* Only the miniport after a successful Restart may reopen the instance for
 * a NEW session. The caller must serialize this against Pause/Halt and keep
 * the instance alive. A previously revoked lease stays revoked. */
NDIS_STATUS KvpDataCandidateResumeByInstance(KVP_INSTANCE_ENTRY_LAB *instance);
/* Caller must hold the miniport's valid adapter context for the whole call.
 * On TRUE, reservation owns a short PnP/session reference until Release.
 * No pointer from a user request may be passed as instance. */
BOOLEAN KvpDataCandidateTxAcquire(KVP_INSTANCE_ENTRY_LAB *instance,
    KVP_SESSION_RESERVATION_LAB *reservation);
VOID KvpDataCandidateTxRelease(KVP_SESSION_RESERVATION_LAB *reservation);
#endif
#endif
