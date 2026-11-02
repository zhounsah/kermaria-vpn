/* LAB_ONLY: independent session/link readiness model; no NDIS link indication.
 * No caller is currently allowed to translate this readiness snapshot to an
 * NDIS status update until teardown/epoch validation is proved in the kernel. */
#include "kvp_link_admission_lab.h"

static int ready_locked(const KVP_LINK_ADMISSION_LAB *s)
{
    return !s->paused && !s->removed && s->epoch != 0 &&
        s->generation != 0 && s->quic_authenticated && s->lease_active &&
        s->tx_consumer_running && s->rx_consumer_running;
}

static VOID invalidate_locked(KVP_LINK_ADMISSION_LAB *state)
{
    state->paused = 1;
    state->quic_authenticated = 0;
    state->lease_active = 0;
    state->tx_consumer_running = 0;
    state->rx_consumer_running = 0;
    state->generation = 0;
    if (state->epoch == ~(ULONG64)0) {
        state->removed = 1;
        state->epoch = 0;
    } else if (state->epoch != 0) ++state->epoch;
}

VOID KvpLinkAdmissionInitialize(KVP_LINK_ADMISSION_LAB *state)
{
    NdisZeroMemory(state, sizeof(*state));
    NdisAllocateSpinLock(&state->lock);
    state->epoch = 1;
    state->paused = 1;
}

VOID KvpLinkAdmissionDestroy(KVP_LINK_ADMISSION_LAB *state)
{
    /* Only after every caller has drained; invalidation is not rundown. */
    NdisFreeSpinLock(&state->lock);
    NdisZeroMemory(state, sizeof(*state));
}

ULONG64 KvpLinkAdmissionResume(KVP_LINK_ADMISSION_LAB *state)
{
    ULONG64 epoch = 0;
    NdisAcquireSpinLock(&state->lock);
    if (state->paused && !state->removed && state->epoch != 0) {
        state->paused = 0;
        epoch = state->epoch;
    }
    NdisReleaseSpinLock(&state->lock);
    return epoch;
}

int KvpLinkAdmissionQuicVerified(KVP_LINK_ADMISSION_LAB *state,
    ULONG64 epoch, ULONG64 instance_generation)
{
    int accepted = 0;
    NdisAcquireSpinLock(&state->lock);
    if (!state->paused && !state->removed && epoch && epoch == state->epoch &&
        instance_generation && (!state->generation || state->generation == instance_generation)) {
        state->generation = instance_generation;
        state->quic_authenticated = 1;
        accepted = 1;
    }
    NdisReleaseSpinLock(&state->lock);
    return accepted;
}

int KvpLinkAdmissionLeaseActive(KVP_LINK_ADMISSION_LAB *state,
    ULONG64 epoch, ULONG64 instance_generation)
{
    int accepted = 0;
    NdisAcquireSpinLock(&state->lock);
    if (!state->paused && !state->removed && epoch && epoch == state->epoch &&
        state->quic_authenticated && state->generation == instance_generation) {
        state->lease_active = 1;
        accepted = 1;
    }
    NdisReleaseSpinLock(&state->lock);
    return accepted;
}

int KvpLinkAdmissionConsumersRunning(KVP_LINK_ADMISSION_LAB *state,
    ULONG64 epoch, ULONG64 instance_generation, int tx, int rx)
{
    int accepted = 0;
    NdisAcquireSpinLock(&state->lock);
    if (!state->paused && !state->removed && epoch && epoch == state->epoch &&
        state->generation == instance_generation && state->lease_active && tx == 1 && rx == 1) {
        state->tx_consumer_running = 1;
        state->rx_consumer_running = 1;
        accepted = 1;
    }
    NdisReleaseSpinLock(&state->lock);
    return accepted;
}

int KvpLinkAdmissionIsReady(KVP_LINK_ADMISSION_LAB *state, ULONG64 epoch)
{
    int ready;
    NdisAcquireSpinLock(&state->lock);
    ready = epoch != 0 && epoch == state->epoch && ready_locked(state);
    NdisReleaseSpinLock(&state->lock);
    return ready;
}

int KvpLinkAdmissionConsumerStopped(KVP_LINK_ADMISSION_LAB *state,
    ULONG64 epoch, ULONG64 instance_generation)
{
    int accepted = 0;
    NdisAcquireSpinLock(&state->lock);
    if (!state->paused && !state->removed && epoch && epoch == state->epoch &&
        instance_generation && instance_generation == state->generation) {
        invalidate_locked(state);
        accepted = 1;
    }
    NdisReleaseSpinLock(&state->lock);
    return accepted;
}

VOID KvpLinkAdmissionInvalidate(KVP_LINK_ADMISSION_LAB *state)
{
    NdisAcquireSpinLock(&state->lock);
    invalidate_locked(state);
    NdisReleaseSpinLock(&state->lock);
}

VOID KvpLinkAdmissionRemove(KVP_LINK_ADMISSION_LAB *state)
{
    NdisAcquireSpinLock(&state->lock);
    state->removed = 1;
    state->paused = 1;
    state->epoch = 0;
    state->generation = 0;
    state->quic_authenticated = 0;
    state->lease_active = 0;
    state->tx_consumer_running = 0;
    state->rx_consumer_running = 0;
    NdisReleaseSpinLock(&state->lock);
}
