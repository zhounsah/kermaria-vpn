#include "ndis_lifecycle_lab.h"
VOID KvpLifecycleInitialize(KVP_LIFECYCLE *state) {
    NdisZeroMemory(state, sizeof(*state)); NdisAllocateSpinLock(&state->lock); state->phase = KVP_PAUSED;
}
VOID KvpLifecycleDestroy(KVP_LIFECYCLE *state) {
    NdisFreeSpinLock(&state->lock); NdisZeroMemory(state, sizeof(*state));
}
NDIS_STATUS KvpLifecycleRestart(KVP_LIFECYCLE *state) {
    NDIS_STATUS status = NDIS_STATUS_FAILURE;
    NdisAcquireSpinLock(&state->lock);
    if (state->phase == KVP_PAUSED && state->active == 0) { state->phase = KVP_RUNNING; status = NDIS_STATUS_SUCCESS; }
    NdisReleaseSpinLock(&state->lock); return status;
}
NDIS_STATUS KvpLifecyclePause(KVP_LIFECYCLE *state) {
    NDIS_STATUS status = NDIS_STATUS_FAILURE;
    NdisAcquireSpinLock(&state->lock);
    if (state->phase == KVP_RUNNING) {
        if (state->active == 0) { state->phase = KVP_PAUSED; status = NDIS_STATUS_SUCCESS; }
        else { state->phase = KVP_PAUSING; status = NDIS_STATUS_PENDING; }
    }
    NdisReleaseSpinLock(&state->lock); return status;
}
int KvpLifecycleAcquire(KVP_LIFECYCLE *state) {
    int acquired = 0;
    NdisAcquireSpinLock(&state->lock);
    if (state->phase == KVP_RUNNING && state->active != (ULONG)~0u) { ++state->active; acquired = 1; }
    NdisReleaseSpinLock(&state->lock); return acquired;
}
int KvpLifecycleRelease(KVP_LIFECYCLE *state) {
    int complete = 0;
    NdisAcquireSpinLock(&state->lock);
    if (state->active != 0) {
        --state->active;
        if (state->active == 0 && state->phase == KVP_PAUSING) { state->phase = KVP_PAUSE_COMPLETING; complete = 1; }
    }
    NdisReleaseSpinLock(&state->lock); return complete;
}
NDIS_STATUS KvpLifecycleAcknowledgePause(KVP_LIFECYCLE *state) {
    NDIS_STATUS status = NDIS_STATUS_FAILURE;
    NdisAcquireSpinLock(&state->lock);
    if (state->phase == KVP_PAUSE_COMPLETING && state->active == 0) {
        state->phase = KVP_PAUSED; status = NDIS_STATUS_SUCCESS;
    }
    NdisReleaseSpinLock(&state->lock); return status;
}
NDIS_STATUS KvpLifecycleHalt(KVP_LIFECYCLE *state) {
    NDIS_STATUS status = NDIS_STATUS_FAILURE;
    NdisAcquireSpinLock(&state->lock);
    if (state->phase == KVP_PAUSED && state->active == 0) { state->phase = KVP_HALTED; status = NDIS_STATUS_SUCCESS; }
    NdisReleaseSpinLock(&state->lock); return status;
}
