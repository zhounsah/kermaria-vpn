#ifndef KVP_SESSION_LEASE_LAB_H
#define KVP_SESSION_LEASE_LAB_H
#include "kvp_file_binding_lab.h"

/* LAB_ONLY; not wired to CREATE, IOCTLs, TX/RX, NDIS or an actual service.
 * Caller is the trusted service broker: each entry must be invoked only after
 * requestor SID verification; Admit additionally requires the broker to have
 * checked signed policy AND the current server's QUIC admission. No field in
 * this API proves either check. file storage and registry must outlive lease
 * and every call; CLEANUP must revoke before draining/destroying them.
 * IRQL <= DISPATCH_LEVEL; all arguments are trusted stable nonpaged memory,
 * with outputs disjoint from input objects. The caller prevents initialization
 * of an already initialized lease. The broker/server must prevent nonce reuse
 * across new files and restarts; this module has no persistent replay journal. */
#define KVP_LEASE_MIN_TICKS 10000000ULL
#define KVP_LEASE_MAX_TICKS 300000000ULL
typedef struct _KVP_SESSION_SNAPSHOT_LAB {
    ULONG64 luid, instance_generation, deadline, observed_time;
    UCHAR instance_id[16], mac[6], organization[16], nonce[16];
} KVP_SESSION_SNAPSHOT_LAB;
typedef struct _KVP_SESSION_LEASE_LAB {
    NDIS_SPIN_LOCK lock;
    KVP_FILE_BINDING_LAB *file;
    KVP_SESSION_SNAPSHOT_LAB session;
    /* Terminal-only receipt. Never used by admission, renewal or data. */
    UCHAR revocation_nonce[16];
    int admitted_once;
    ULONG64 last_time;
    int active, sealed;
} KVP_SESSION_LEASE_LAB;

/* Reserves the single lease slot of a bound FILE_OBJECT permanently, including
 * after lease destruction. A new session needs a new opened/bound file. */
NDIS_STATUS KvpSessionLeaseInitialize(KVP_SESSION_LEASE_LAB *lease, KVP_FILE_BINDING_LAB *file);
/* One successful admission per file lease. Claim and all PnP attributes are
 * checked under a temporary instance reference. Nonce and organization are
 * nonzero broker-provided labels, not authentication or durable replay proof. */
NDIS_STATUS KvpSessionLeaseAdmit(KVP_SESSION_LEASE_LAB *lease,
    const UCHAR instance_id[16], const UCHAR mac[6], ULONG64 luid, ULONG64 generation,
    const UCHAR organization[16], const UCHAR nonce[16], ULONG64 ttl, ULONG64 *deadline);
/* A matching nonce and exact previous deadline implement single-use renewal;
 * renewals must extend the deadline and can never revive an expired lease. */
NDIS_STATUS KvpSessionLeaseRenew(KVP_SESSION_LEASE_LAB *lease,
    const UCHAR nonce[16], ULONG64 previous_deadline, ULONG64 ttl, ULONG64 *deadline);
/* Inspection is only a point-in-time observation, NOT a permit for a later
 * effect. Actual data admission must atomically reserve its own lifetime,
 * check lease, lifecycle RUNNING, expiry and revocation at commit, and drain
 * operations on revocation. This API cannot guarantee any such side effect. */
NDIS_STATUS KvpSessionLeaseInspect(KVP_SESSION_LEASE_LAB *lease,
    KVP_SESSION_SNAPSHOT_LAB *snapshot);
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
/* Internal data admission only. Caller already holds registry.lock and the
 * owning session lock, so no binding lookup is allowed here. Seals on expiry,
 * clock rollback or PnP identity drift. This is a point-in-time gate; Pause
 * and worker reservations still guard the actual indication. */
BOOLEAN KvpSessionLeaseCurrentForData(KVP_SESSION_LEASE_LAB *lease,
    const KVP_INSTANCE_ENTRY_LAB *entry);
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
/* Caller holds registry and session locks. A successful snapshot authorizes
 * no later effect. On terminal=TRUE, the lease is sealed: the caller must
 * revoke its exact publication/owner before releasing those outer locks.
 * A mismatched nonce on a live lease is nonterminal and must not revoke it. */
BOOLEAN KvpSessionLeaseMatchTrial(KVP_SESSION_LEASE_LAB *lease,
    const KVP_INSTANCE_ENTRY_LAB *entry, const UCHAR nonce[16], ULONG64 *deadline,
    BOOLEAN *terminal);
#endif
#endif
/* Terminal and idempotent. This denies future Inspect/Renew/Admit, but does
 * not stop or drain an operation already admitted elsewhere. Not connected to
 * CLEANUP, Pause, Halt, a timer, policy expiry or QUIC. */
NDIS_STATUS KvpSessionLeaseRevoke(KVP_SESSION_LEASE_LAB *lease);
/* Authenticate teardown even after expiry/PnP sealed and erased session.
 * This proves only the original lease identity, never completion of drain. */
BOOLEAN KvpSessionLeaseMatchesRevocation(KVP_SESSION_LEASE_LAB *lease, const UCHAR nonce[16]);
/* Only after Revoke and external quiescence of all entrants. */
VOID KvpSessionLeaseDestroy(KVP_SESSION_LEASE_LAB *lease);
#endif
