#ifndef KVP_NDIS_LIFECYCLE_LAB_H
#define KVP_NDIS_LIFECYCLE_LAB_H
#include <ndis.h>
typedef enum { KVP_PAUSED, KVP_RUNNING, KVP_PAUSING, KVP_HALTED } KVP_LIFECYCLE_PHASE;
typedef struct _KVP_LIFECYCLE {
    NDIS_SPIN_LOCK lock;
    KVP_LIFECYCLE_PHASE phase;
    ULONG active;
} KVP_LIFECYCLE;
VOID KvpLifecycleInitialize(KVP_LIFECYCLE *state);
/* Caller must ensure no concurrent users or outstanding pause completion. */
VOID KvpLifecycleDestroy(KVP_LIFECYCLE *state);
NDIS_STATUS KvpLifecycleRestart(KVP_LIFECYCLE *state);
NDIS_STATUS KvpLifecyclePause(KVP_LIFECYCLE *state);
int KvpLifecycleAcquire(KVP_LIFECYCLE *state);
/* Returns 1 once for the caller responsible for completing a pending pause. */
int KvpLifecycleRelease(KVP_LIFECYCLE *state);
NDIS_STATUS KvpLifecycleHalt(KVP_LIFECYCLE *state);
#endif
