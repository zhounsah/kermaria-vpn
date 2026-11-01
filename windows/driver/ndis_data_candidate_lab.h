#ifndef KVP_NDIS_DATA_CANDIDATE_LAB_H
#define KVP_NDIS_DATA_CANDIDATE_LAB_H
#include "kvp_instance_registry_lab.h"
#include "ndis_resources_lab.h"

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
BOOLEAN KvpAdapterCandidateResolve(KVP_INSTANCE_ENTRY_LAB *instance,
    KVP_ADAPTER_DATA_VIEW_LAB *view);
/* Control-only cleanup; caller owns a PnP reference for the entire call,
 * has stopped/drained old-session producers and retains the exclusive claim
 * until return. The callee cannot prove reference ownership. A stale caller
 * must never purge after relinquishing the claim to another session. */
NDIS_STATUS KvpAdapterCandidatePurge(KVP_INSTANCE_ENTRY_LAB *instance);
#endif
#endif
