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

NDIS_STATUS KvpPauseTicketInitialize(KVP_PAUSE_TICKET_LAB *ticket,
    PVOID acquired_adapter_reference, NDIS_HANDLE miniport_handle)
{
    if (!ticket || !acquired_adapter_reference || !miniport_handle) return NDIS_STATUS_INVALID_DATA;
    NdisZeroMemory(ticket, sizeof(*ticket));
    NdisAllocateSpinLock(&ticket->lock);
    ticket->adapter_reference = acquired_adapter_reference;
    ticket->miniport_handle = miniport_handle;
    return NDIS_STATUS_SUCCESS;
}
VOID KvpPauseTicketMarkReturned(KVP_PAUSE_TICKET_LAB *ticket)
{
    NdisAcquireSpinLock(&ticket->lock);
    ticket->pending_returned = 1;
    NdisReleaseSpinLock(&ticket->lock);
}
VOID KvpPauseTicketMarkDrained(KVP_PAUSE_TICKET_LAB *ticket)
{
    NdisAcquireSpinLock(&ticket->lock);
    ticket->drained = 1;
    NdisReleaseSpinLock(&ticket->lock);
}
int KvpPauseTicketTake(KVP_PAUSE_TICKET_LAB *ticket,
    PVOID *adapter_reference, NDIS_HANDLE *miniport_handle)
{
    int taken = 0;
    if (!ticket || !adapter_reference || !miniport_handle) return 0;
    NdisAcquireSpinLock(&ticket->lock);
    if (!ticket->taken && ticket->pending_returned && ticket->drained) {
        *adapter_reference = ticket->adapter_reference;
        *miniport_handle = ticket->miniport_handle;
        ticket->adapter_reference = NULL;
        ticket->miniport_handle = NULL;
        ticket->taken = 1;
        taken = 1;
    }
    NdisReleaseSpinLock(&ticket->lock);
    return taken;
}
VOID KvpPauseTicketDestroy(KVP_PAUSE_TICKET_LAB *ticket)
{
    NdisFreeSpinLock(&ticket->lock);
}
