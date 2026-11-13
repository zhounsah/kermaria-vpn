#ifndef KVP_NDIS_LINK_OWNER_TRIAL_LAB_H
#define KVP_NDIS_LINK_OWNER_TRIAL_LAB_H
#include "kvp_ndis.h"

#define KVP_LINK_EFFECT_CAPACITY_TRIAL 32u
#define KVP_LINK_EFFECT_TX_TRIAL 1u
#define KVP_LINK_EFFECT_RX_TRIAL 2u
#define KVP_LINK_ATTESTED_FLAGS_TRIAL 7u

/* Kernel-derived selectors and opaque lifetime identities. The service SID
 * attests QUIC/pumps; none of these bytes authenticates QUIC in the kernel. */
typedef struct _KVP_LINK_TUPLE_TRIAL_LAB {
    PVOID file_token, session_token, claimant;
    ULONG64 claim_generation, luid, instance_generation, availability_epoch, deadline;
    ULONG64 observed_time; /* kernel clock floor, not part of tuple identity */
    UCHAR lease_nonce[16], kvp3_session_id[16];
    ULONG attested_flags;
} KVP_LINK_TUPLE_TRIAL_LAB;

/* Private, zero-initialized, noncopyable storage, live through Release.
 * Caller independently pins the adapter; this token is not a PnP reference. */
typedef struct _KVP_LINK_EFFECT_REF_TRIAL_LAB {
    PVOID owner_address, owner;
    ULONG64 admission_number, serial;
    ULONG slot, kind;
} KVP_LINK_EFFECT_REF_TRIAL_LAB;

/* LAB_ONLY: timer owned by the DATA_TRIAL miniport; no readiness IOCTL.
 * Storage and miniport must remain live until Destroy returns. External owner
 * serializes Initialize/Destroy against ALL API callers. Never destroy from a
 * timer callback or from an indication. No function authenticates QUIC. */
typedef struct _KVP_LINK_OWNER_TRIAL_LAB {
    NDIS_SPIN_LOCK lock;
    NDIS_HANDLE timer, miniport;
    ULONG64 epoch, deadline, last_time;
    ULONG64 pump_tx_deadline, pump_rx_deadline; /* exact active tuple, 100 ns */
    int active, stopped, removed, indicating, indicated, force_disconnect;
    ULONG rx_effects, tx_effects; /* includes typed effect reservations */
    KVP_LINK_TUPLE_TRIAL_LAB tuple;
    int tuple_bound, tuple_closed;
    ULONG64 admission_number, next_admission_number, next_effect_serial;
    PVOID effect_addresses[KVP_LINK_EFFECT_CAPACITY_TRIAL];
    ULONG64 effect_serials[KVP_LINK_EFFECT_CAPACITY_TRIAL];
    ULONG effect_kinds[KVP_LINK_EFFECT_CAPACITY_TRIAL];
    VOID (*pause_drained)(PVOID context);
    PVOID pause_context;
    VOID (*lease_observer)(PVOID context);
    PVOID lease_context;
} KVP_LINK_OWNER_TRIAL_LAB;

NDIS_STATUS KvpLinkOwnerTrialInitialize(KVP_LINK_OWNER_TRIAL_LAB *owner, NDIS_HANDLE miniport);
/* Register once before instance publication, PASSIVE_LEVEL. Observer/context
 * remain live through Destroy's periodic timer cancellation. Called outside
 * owner.lock, before indications; must not wait, destroy or admit a session. */
VOID KvpLinkOwnerTrialSetLeaseObserver(KVP_LINK_OWNER_TRIAL_LAB *owner,
    VOID (*observer)(PVOID), PVOID context);
/* Stages an exact binding; nonzero is a preparation number, NEVER admission.
 * Caller already holds binding/registry/session protection and a PnP pin.
 * Tuple storage is stable/private and disjoint from the owner and outputs.
 * No path here sets active or emits an ACK. A closed tuple cannot be revived;
 * replacement requires a strictly newer kernel claim after complete drainage. */
ULONG64 KvpLinkOwnerTrialPrepare(KVP_LINK_OWNER_TRIAL_LAB *owner,
    const KVP_LINK_TUPLE_TRIAL_LAB *tuple);
/* Internal commit primitive, never an IOCTL by itself. Caller holds the
 * binding/registry/session/lease transaction, the adapter send_lock and its
 * independent PnP pin. It accepts only the exact prepared tuple and number;
 * no NDIS callback occurs under owner.lock. Publication is left to the timer. */
ULONG64 KvpLinkOwnerTrialCommitPrepared(KVP_LINK_OWNER_TRIAL_LAB *owner,
    const KVP_LINK_TUPLE_TRIAL_LAB *tuple, ULONG64 number,
    ULONG64 tx_deadline, ULONG64 rx_deadline);
BOOLEAN KvpLinkOwnerTrialPumpHeartbeat(KVP_LINK_OWNER_TRIAL_LAB *owner,
    PVOID file_token, PVOID session_token, ULONG64 generation, ULONG64 epoch,
    const UCHAR nonce[16], ULONG direction, ULONG64 deadline);
/* Prepared or active exact tuple. Caller holds binding/registry/session/lease and
 * send_lock, validates the bounded TTL and exact live lease, and passes its
 * actual deadline/last_time fields as private, disjoint commit storage.
 * All three deadlines and both clock floors are written under owner.lock.
 * Existing effects retain their old tuple and become stale for a future
 * Current check, but still release their registered token. No admission,
 * ACK, callbacks or acquisition of an outer lock occurs here. */
BOOLEAN KvpLinkOwnerTrialRenewPrepared(KVP_LINK_OWNER_TRIAL_LAB *owner,
    const KVP_LINK_TUPLE_TRIAL_LAB *tuple, ULONG64 number, ULONG64 ttl,
    ULONG64 *lease_deadline, ULONG64 *lease_time, ULONG64 *deadline);
/* Requires the same kernel-validated tuple and adapter pin. Caller holds the
 * outer registry/session/lease and adapter-running protection THROUGH Reserve,
 * rather than passing an unprotected readiness snapshot. The primitive itself
 * takes only owner.lock and performs no registry, lease or NDIS callback.
 * Prepared owners cannot reserve: active remains hard-denied by Admit.
 * Release is serialized under owner.lock, including duplicate calls. */
BOOLEAN KvpLinkOwnerTrialReserveEffect(KVP_LINK_OWNER_TRIAL_LAB *owner,
    const KVP_LINK_TUPLE_TRIAL_LAB *tuple, ULONG64 admission_number,
    ULONG kind, KVP_LINK_EFFECT_REF_TRIAL_LAB *reference);
NDIS_STATUS KvpLinkOwnerTrialReleaseEffect(KVP_LINK_OWNER_TRIAL_LAB *owner,
    KVP_LINK_EFFECT_REF_TRIAL_LAB *reference);
/* Revalidate an already reserved effect immediately before its final action.
 * Same outer protection as Reserve, no new token or counter. */
BOOLEAN KvpLinkOwnerTrialEffectCurrent(KVP_LINK_OWNER_TRIAL_LAB *owner,
    const KVP_LINK_TUPLE_TRIAL_LAB *tuple, ULONG64 number,
    const KVP_LINK_EFFECT_REF_TRIAL_LAB *reference);
/* Hard-deny until Pause drains all in-flight indications and the verified
 * session, consumers and kernel lease are bound to the same lifetime. */
ULONG64 KvpLinkOwnerTrialAdmit(KVP_LINK_OWNER_TRIAL_LAB *owner, ULONG64 deadline);
int KvpLinkOwnerTrialRenew(KVP_LINK_OWNER_TRIAL_LAB *owner, ULONG64 epoch,
                           ULONG64 previous_deadline, ULONG64 deadline);
VOID KvpLinkOwnerTrialStop(KVP_LINK_OWNER_TRIAL_LAB *owner);
/* Nonblocking invalidation of the session currently owned by the caller.
 * Caller must serialize the exact session identity with replacement. */
VOID KvpLinkOwnerTrialSessionRevoked(KVP_LINK_OWNER_TRIAL_LAB *owner);
/* Legacy unbound model only. A bound tuple refuses this untyped path; use
 * Reserve/ReleaseEffect instead. No new effect on expiry/revoke/stop. */
BOOLEAN KvpLinkOwnerTrialRxBegin(KVP_LINK_OWNER_TRIAL_LAB *owner);
VOID KvpLinkOwnerTrialRxEnd(KVP_LINK_OWNER_TRIAL_LAB *owner);
/* Snapshot only: FALSE while an indication or disconnect is outstanding.
 * Caller keeps owner alive and must prevent a new admission around any ACK. */
BOOLEAN KvpLinkOwnerTrialRevocationDrained(KVP_LINK_OWNER_TRIAL_LAB *owner);
/* Nonblocking. Returns 0 if already drained, 1 if callback was registered,
 * -1 for invalid or duplicate registration. Callback runs after all status
 * indications return, outside the lock, and must never wait for this DPC. */
int KvpLinkOwnerTrialBeginPause(KVP_LINK_OWNER_TRIAL_LAB *owner,
                                VOID (*drained)(PVOID), PVOID context);
int KvpLinkOwnerTrialResume(KVP_LINK_OWNER_TRIAL_LAB *owner);
VOID KvpLinkOwnerTrialRemove(KVP_LINK_OWNER_TRIAL_LAB *owner);
/* PASSIVE_LEVEL; must not race a caller and cannot run on the timer stack.
 * Caller must have drained typed TX/RX references and their independent pins. */
VOID KvpLinkOwnerTrialDestroy(KVP_LINK_OWNER_TRIAL_LAB *owner);
#endif
