#ifndef KVP_NDIS_EFFECT_TRIAL_LAB_H
#define KVP_NDIS_EFFECT_TRIAL_LAB_H
#include "kvp_instance_registry_lab.h"
#include "ndis_link_owner_trial_lab.h"
#define KVP_TRIAL_EFFECT_TAG 'ePvK'

struct _KVP_ADAPTER_RESOURCES;
/* Private noncopyable storage. Acquire owns an independent instance pin;
 * no session/file reference survives a callback. tuple pointers are opaque
 * identities after acquisition and MUST NEVER be dereferenced on release.
 * Current/use is exclusive and MUST NOT race Release on this storage.
 * Only duplicate Release calls may overlap; keep storage live through all.
 * Ordinary failure releases its pin; corrupted private tokens quarantine it. */
typedef struct _KVP_TRIAL_EFFECT_LAB {
    PVOID volatile release_owner;
    KVP_INSTANCE_ENTRY_LAB *instance;
    struct _KVP_ADAPTER_RESOURCES *resources;
    NDIS_HANDLE miniport;
    KVP_LINK_TUPLE_TRIAL_LAB tuple;
    ULONG64 number;
    KVP_LINK_EFFECT_REF_TRIAL_LAB link;
} KVP_TRIAL_EFFECT_LAB;

static __inline BOOLEAN KvpTrialTupleSameIdentity(const KVP_LINK_TUPLE_TRIAL_LAB *a,
    const KVP_LINK_TUPLE_TRIAL_LAB *b)
{
    ULONG i;
    if (a->file_token != b->file_token || a->session_token != b->session_token ||
        a->claimant != b->claimant || a->claim_generation != b->claim_generation ||
        a->luid != b->luid || a->instance_generation != b->instance_generation ||
        a->availability_epoch != b->availability_epoch ||
        a->attested_flags != b->attested_flags) return FALSE;
    for (i=0;i<16;++i)
        if (a->lease_nonce[i] != b->lease_nonce[i] || a->kvp3_session_id[i] != b->kvp3_session_id[i]) return FALSE;
    return (BOOLEAN)1;
}
static __inline BOOLEAN KvpTrialTupleEqual(const KVP_LINK_TUPLE_TRIAL_LAB *a,
    const KVP_LINK_TUPLE_TRIAL_LAB *b)
{
    return (BOOLEAN)(a->deadline == b->deadline && KvpTrialTupleSameIdentity(a,b));
}
/* State caller owns file/session and PnP reservation until Acquire returns.
 * Current is for an already owned effect; it never acquires a file reference.
 * Release never calls NDIS or dereferences a session/file, even after CLOSE. */
struct _KVP_SESSION_STATE_LAB;
BOOLEAN KvpDataCandidateEffectAcquireTrial(struct _KVP_SESSION_STATE_LAB *state,
    KVP_INSTANCE_ENTRY_LAB *entry, ULONG kind, KVP_TRIAL_EFFECT_LAB *effect);
BOOLEAN KvpDataCandidateEffectCurrentTrial(KVP_TRIAL_EFFECT_LAB *effect);
NDIS_STATUS KvpDriverTrialEffectRelease(KVP_TRIAL_EFFECT_LAB *effect);
/* Single private owner only, no concurrent use/Release; frees heap storage on
 * success, retains it and the pin on invariant failure. */
NDIS_STATUS KvpDriverTrialEffectDispose(KVP_TRIAL_EFFECT_LAB *effect);
/* Internal bridges: outer registry/session/lease held; Acquire also binding.
 * Caller supplies the independent PnP pin and retains it on failure. */
BOOLEAN KvpDriverTrialEffectAcquireLocked(KVP_INSTANCE_ENTRY_LAB *entry,
    const KVP_LINK_TUPLE_TRIAL_LAB *tuple, ULONG64 number, ULONG kind, KVP_TRIAL_EFFECT_LAB *effect, BOOLEAN *terminal);
BOOLEAN KvpDriverTrialEffectCurrentLocked(KVP_INSTANCE_ENTRY_LAB *entry,
    const KVP_LINK_TUPLE_TRIAL_LAB *current_tuple, KVP_TRIAL_EFFECT_LAB *effect, BOOLEAN *terminal);
#endif
