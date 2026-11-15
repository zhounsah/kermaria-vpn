#ifndef KVP_INSTANCE_REGISTRY_LAB_H
#define KVP_INSTANCE_REGISTRY_LAB_H
#include "kvp_ndis.h"

/* LAB_ONLY: linked to miniport Initialize/Halt and the control object.
 * Owner initializes each entry once, keeps it nonpaged and alive through
 * WithdrawAndDrain, and serializes publication/withdrawal for that entry.
 * Registry itself outlives every caller and every entry, including releases.
 * No caller may retain entry data after Release. Never use an IOCTL value as
 * proof of identity: the owner obtains the LUID from the actual NDIS instance.
 * Generation starts from a CNG-generated per-load value and is unique within
 * one initialized registry lifetime. It is not an authorization token. */
#define KVP_INSTANCE_REGISTRY_CAPACITY 16
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
#define KVP_TERMINAL_DRAIN_CAPACITY 64
typedef struct _KVP_TERMINAL_DRAIN_LAB {
    ULONG64 luid, generation;
} KVP_TERMINAL_DRAIN_LAB;
#endif
typedef struct _KVP_INSTANCE_ENTRY_LAB {
    EX_RUNDOWN_REF users;
    ULONG64 luid;
    ULONG64 generation;
    UCHAR instance_id[16];
    UCHAR mac[6];
    int has_identity;
    PVOID adapter;
    PVOID claimant; /* opaque file token, never dereferenced */
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
    struct _KVP_INSTANCE_REGISTRY_LAB *candidate_registry;
    PVOID candidate_session; /* protected by candidate_registry->lock */
    PVOID candidate_owner; /* associated FILE_OBJECT session, same lock */
    int candidate_paused; /* closed until successful miniport Restart */
    int candidate_epoch_exhausted;
    ULONG64 candidate_epoch; /* changed on every Stop, never wraps */
    ULONG64 candidate_claim_epoch; /* captured atomically with claimant */
    ULONG64 candidate_claim_generation; /* unique after owner transfer */
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
    PVOID trial_revocation_session; /* opaque; registry lock, never dereferenced */
    ULONG64 trial_revocation_claim_generation;
#endif
#endif
    int published;
    int withdrawal_drained; /* owner-only after users rundown completes */
} KVP_INSTANCE_ENTRY_LAB;
typedef struct _KVP_INSTANCE_REGISTRY_LAB {
    NDIS_SPIN_LOCK lock;
    KVP_INSTANCE_ENTRY_LAB *entries[KVP_INSTANCE_REGISTRY_CAPACITY];
    ULONG64 next_generation;
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
    KVP_TERMINAL_DRAIN_LAB terminal_drains[KVP_TERMINAL_DRAIN_CAPACITY];
    ULONG terminal_drain_next;
#endif
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
    ULONG64 next_retirement_generation; /* unique claim-owner serial until exhaustion */
#endif
} KVP_INSTANCE_REGISTRY_LAB;

/* Initialize and destroy at PASSIVE_LEVEL with external exclusive ownership.
 * Destroy requires all entries drained and no current or future caller. */
/* The caller supplies a nonzero system RNG value at PASSIVE_LEVEL. Failure
 * to obtain one must fail DriverEntry; never fall back to a fixed value. */
NDIS_STATUS KvpInstanceRegistryInitialize(KVP_INSTANCE_REGISTRY_LAB *registry,
    ULONG64 initial_generation);
VOID KvpInstanceRegistryDestroy(KVP_INSTANCE_REGISTRY_LAB *registry);
/* PASSIVE_LEVEL: initializes rundown protection before publication. */
VOID KvpInstanceEntryInitialize(KVP_INSTANCE_ENTRY_LAB *entry);
/* Publish only once per initialized entry, at <= DISPATCH_LEVEL. No duplicate
 * live LUID, zero LUID, exhausted generation or full registry is accepted. */
NDIS_STATUS KvpInstancePublish(KVP_INSTANCE_REGISTRY_LAB *registry,
    KVP_INSTANCE_ENTRY_LAB *entry, ULONG64 luid, PVOID adapter);
/* Production candidate: identity and MAC are copied from trusted PnP setup;
 * duplicate live IDs or MACs, including entries being drained, are rejected. */
NDIS_STATUS KvpInstancePublishWithIdentity(KVP_INSTANCE_REGISTRY_LAB *registry,
    KVP_INSTANCE_ENTRY_LAB *entry, ULONG64 luid, PVOID adapter,
    const UCHAR instance_id[16], const UCHAR mac[6]);
/* Lookup and release at <= DISPATCH_LEVEL. Generation must match exactly.
 * Adapter and generation stay immutable until the acquired reference is released. */
KVP_INSTANCE_ENTRY_LAB *KvpInstanceAcquire(KVP_INSTANCE_REGISTRY_LAB *registry,
    ULONG64 luid, ULONG64 generation);
VOID KvpInstanceRelease(KVP_INSTANCE_ENTRY_LAB *entry);
/* Snapshot of a currently published LUID; BIND must still check the returned
 * generation atomically because the instance may disappear immediately. */
NDIS_STATUS KvpInstanceQueryGeneration(KVP_INSTANCE_REGISTRY_LAB *registry,
    ULONG64 luid, ULONG64 *generation);
NDIS_STATUS KvpInstanceQueryIdentity(KVP_INSTANCE_REGISTRY_LAB *registry,
    ULONG64 luid, ULONG64 *generation, UCHAR instance_id[16], UCHAR mac[6]);
/* The registry storage is owned by
 * the miniport driver; no caller may outlive the registry's actual lifecycle. */
KVP_INSTANCE_REGISTRY_LAB *KvpDriverInstanceRegistryLab(VOID);
/* Internal primitives for file bindings: a claim holds no instance reference.
 * Only an authenticated file context may use its stable address as claimant.
 * Its owner must drain operations before releasing the claim. */
NDIS_STATUS KvpInstanceClaim(KVP_INSTANCE_REGISTRY_LAB *registry,
    ULONG64 luid, ULONG64 generation, PVOID claimant);
KVP_INSTANCE_ENTRY_LAB *KvpInstanceAcquireClaim(KVP_INSTANCE_REGISTRY_LAB *registry,
    ULONG64 luid, ULONG64 generation, PVOID claimant);
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
/* Capture a short reference without holding binding.operations. `retired=1`
 * means this exact generation is absent/unpublished; caller may rely on it
 * only if its owner closes/purges the queue BEFORE withdrawal. */
NDIS_STATUS KvpInstanceAcquireClaimForDrain(KVP_INSTANCE_REGISTRY_LAB *registry,
    ULONG64 luid, ULONG64 generation, PVOID claimant,
    KVP_INSTANCE_ENTRY_LAB **entry, int *retired);
KVP_INSTANCE_ENTRY_LAB *KvpInstanceAcquireClaimGeneration(KVP_INSTANCE_REGISTRY_LAB *registry,
    ULONG64 luid, ULONG64 generation, PVOID claimant, ULONG64 claim_generation);
/* Data-only admission, linearized with Stop/Unpublish and session phase under
 * registry -> session lock. The returned PnP pin protects memory, not a long
 * permission to indicate: the adapter must separately admit each queued work
 * item before enqueue and Pause must drain it. */
KVP_INSTANCE_ENTRY_LAB *KvpInstanceAcquireActiveDataClaimGeneration(
    KVP_INSTANCE_REGISTRY_LAB *registry, ULONG64 luid, ULONG64 generation,
    PVOID claimant, ULONG64 claim_generation);
/* Candidate-only ownership handoff after the old file/session has been sealed
 * and drained by its caller. The registry compares opaque tokens under its
 * lock, requires a published instance without a candidate session, and invalidates its
 * publication/epoch in the same critical section. No PnP reference is moved:
 * the caller must separately prove the new owner's storage and Halt lifetime.
 * An independent generation is returned for stale-ticket rejection, with
 * exhaustion closed. This primitive alone does not authorize data or make
 * cleanup nonblocking. */
NDIS_STATUS KvpInstanceTransferClaimForRetirement(KVP_INSTANCE_REGISTRY_LAB *registry,
    ULONG64 luid, ULONG64 generation, PVOID old_claimant, PVOID retirement_claimant,
    ULONG64 *retirement_generation);
/* KVA1 candidate handoff before publishing the active session. Unlike final
 * retirement this preserves candidate_owner and claim_epoch, so the exact
 * associated session may continue to acquire its binding and publish once.
 * Caller serializes binding token replacement with all file operations and
 * must roll back/revoke if publication fails. The returned owner serial is
 * unique for this registry lifetime, not a server authorization. */
NDIS_STATUS KvpInstanceTransferActiveClaim(KVP_INSTANCE_REGISTRY_LAB *registry,
    ULONG64 luid, ULONG64 generation, PVOID old_claimant, PVOID new_claimant,
    PVOID expected_session, ULONG64 *claim_generation);
#endif
VOID KvpInstanceReleaseClaim(KVP_INSTANCE_REGISTRY_LAB *registry,
    ULONG64 luid, ULONG64 generation, PVOID claimant);
/* Called once by the owner at PASSIVE_LEVEL, with no reference held by caller.
 * Unpublishes under the lookup lock before waiting for acquired users. The
 * LUID remains reserved until drain completes, preventing overlapping owners.
 * A false return leaves storage ownership and cleanup with the caller. */
NDIS_STATUS KvpInstanceWithdrawAndDrain(KVP_INSTANCE_REGISTRY_LAB *registry,
    KVP_INSTANCE_ENTRY_LAB *entry);
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
/* Halt owner only: AFTER sends, queue, instance users, link effects and
 * adapter resources have all drained/destroyed. Withdrawal alone is no proof.
 * Bounded history, scoped to this driver load; eviction fails closed. */
NDIS_STATUS KvpInstanceRecordHaltDrain(KVP_INSTANCE_REGISTRY_LAB *registry,
    const KVP_INSTANCE_ENTRY_LAB *entry);
BOOLEAN KvpInstanceHaltDrained(KVP_INSTANCE_REGISTRY_LAB *registry,
    ULONG64 luid, ULONG64 generation);
#endif
#endif
