#ifndef KVP_FILE_BINDING_LAB_H
#define KVP_FILE_BINDING_LAB_H
#include "kvp_instance_registry_lab.h"

/* LAB_ONLY; a binding is not connected to data IOCTLs. A binding
 * confers no authentication: the caller must verify CREATE's security context,
 * choose a server-authorized actual PnP instance and protect against handle
 * transfer before using this module. The identity is scoped to this registry
 * lifetime; it is not a durable identity, certificate or authorization.
 * Storage and registry must be nonpaged and outlive every possible callback.
 * OS/file-object lifetime and rundown of late dispatch entry are external. */
typedef struct _KVP_FILE_BINDING_LAB {
    NDIS_SPIN_LOCK lock;
    EX_RUNDOWN_REF operations;
    KVP_INSTANCE_REGISTRY_LAB *registry;
    ULONG64 luid, generation;
    int attempted, bound, closed, operations_drained, claim_released;
    int lease_slot_claimed; /* irreversible for this FILE_OBJECT */
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
    PVOID candidate_claimant; /* protected by lock; binding until transfer */
    ULONG64 candidate_claim_generation;
    int candidate_claim_transferred;
#endif
} KVP_FILE_BINDING_LAB;

/* Initialization runs at PASSIVE_LEVEL: it initializes rundown protection.
 * Caller serializes initialization/destruction and calls close only once.
 * Destroy only after close returns and all possible entrants are gone. */
VOID KvpFileBindingInitialize(KVP_FILE_BINDING_LAB *binding,
    KVP_INSTANCE_REGISTRY_LAB *registry);
VOID KvpFileBindingDestroy(KVP_FILE_BINDING_LAB *binding);
/* One well-formed attempt per file. Success means exclusive ownership of an
 * exact live LUID/generation at the instant of claim; a concurrent Halt can
 * immediately invalidate it. A failed attempt cannot be retried. */
NDIS_STATUS KvpFileBindingBind(KVP_FILE_BINDING_LAB *binding,
    ULONG64 luid, ULONG64 generation);
/* Protect a synchronous control operation, even while no instance is bound.
 * The caller must separately protect binding storage from concurrent CLOSE. */
BOOLEAN KvpFileBindingBeginControl(KVP_FILE_BINDING_LAB *binding);
VOID KvpFileBindingEndControl(KVP_FILE_BINDING_LAB *binding);
/* Returns a temporary reference; caller must release it before accessing the
 * file context after release. Never store adapter or entry beyond that point. */
KVP_INSTANCE_ENTRY_LAB *KvpFileBindingAcquire(KVP_FILE_BINDING_LAB *binding);
VOID KvpFileBindingRelease(KVP_FILE_BINDING_LAB *binding, KVP_INSTANCE_ENTRY_LAB *entry);
/* PASSIVE_LEVEL: Stop denies new operations and waits existing operations but
 * retains the exclusive claim. After session revoke/drain/purge, ReleaseClaim
 * releases it. Calls to Stop/ReleaseClaim/Destroy must be externally serialized.
 * DATA_TRIAL closes the exact associated session/link before the wait, under
 * binding -> registry -> session -> lease/owner locks. This is invalidation,
 * not proof of RX/link drainage. The convenience Close is only for a file
 * without a session/data pipeline. */
NDIS_STATUS KvpFileBindingStop(KVP_FILE_BINDING_LAB *binding);
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
/* Caller owns authenticated binding/session rundown and a private, stable
 * independent owner, which must outlive the claim. Serialize exactly one
 * transfer with acquisition using binding.lock -> registry.lock. No production
 * caller: owner initialization, retirement and cleanup are not wired yet.
 * After transfer ReleaseClaim refuses; the independent owner must retire. */
NDIS_STATUS KvpFileBindingTransferActiveCandidate(KVP_FILE_BINDING_LAB *binding,
    PVOID expected_session, PVOID new_owner, ULONG64 *claim_generation);
/* Stop closes admission atomically with the binding snapshot, takes at most a
 * short independent PnP reference and then drains binding.operations. The
 * caller must release *entry after purge and before releasing the claim. */
NDIS_STATUS KvpFileBindingStopCandidate(KVP_FILE_BINDING_LAB *binding,
    KVP_INSTANCE_ENTRY_LAB **entry, int *retired);
/* Only while the caller owns FILE_OBJECT rundown and serializes claim release. */
NDIS_STATUS KvpFileBindingCaptureCandidate(KVP_FILE_BINDING_LAB *binding,
    KVP_INSTANCE_ENTRY_LAB **entry, int *retired);
#endif
NDIS_STATUS KvpFileBindingReleaseClaim(KVP_FILE_BINDING_LAB *binding);
NDIS_STATUS KvpFileBindingClose(KVP_FILE_BINDING_LAB *binding);
#endif
