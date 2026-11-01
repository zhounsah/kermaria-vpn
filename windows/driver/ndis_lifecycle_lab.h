#ifndef KVP_NDIS_LIFECYCLE_LAB_H
#define KVP_NDIS_LIFECYCLE_LAB_H
#include "kvp_ndis.h"
typedef enum { KVP_PAUSED, KVP_RUNNING, KVP_PAUSING, KVP_PAUSE_COMPLETING, KVP_HALTED } KVP_LIFECYCLE_PHASE;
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
/* Returns 1 once to reserve the pending pause completion; state is not paused yet. */
int KvpLifecycleRelease(KVP_LIFECYCLE *state);
/* Model only: caller must serialize completion acknowledgement against NDIS/PnP. */
NDIS_STATUS KvpLifecycleAcknowledgePause(KVP_LIFECYCLE *state);
NDIS_STATUS KvpLifecycleHalt(KVP_LIFECYCLE *state);

/* LAB_ONLY model of one deferred NDIS pause completion, not wired to NDIS.
 * The owner transfers an already acquired adapter reference into the ticket.
 * Both drain and the externally established return of PENDING are required
 * before the reference and NDIS handle can be taken exactly once. There is
 * currently NO proven kernel hook establishing that return; do not use this
 * model to call NdisMPauseComplete. */
typedef struct _KVP_PAUSE_TICKET_LAB {
    NDIS_SPIN_LOCK lock;
    PVOID adapter_reference;
    NDIS_HANDLE miniport_handle;
    int pending_returned, drained, taken;
} KVP_PAUSE_TICKET_LAB;
NDIS_STATUS KvpPauseTicketInitialize(KVP_PAUSE_TICKET_LAB *ticket,
    PVOID acquired_adapter_reference, NDIS_HANDLE miniport_handle);
VOID KvpPauseTicketMarkReturned(KVP_PAUSE_TICKET_LAB *ticket);
VOID KvpPauseTicketMarkDrained(KVP_PAUSE_TICKET_LAB *ticket);
/* Returns 1 once, transferring the reference and a copied NDIS handle. The
 * receiver must release that reference exactly once. No output is modified
 * on failure. Ticket storage must outlive every possible entrant. */
int KvpPauseTicketTake(KVP_PAUSE_TICKET_LAB *ticket,
    PVOID *adapter_reference, NDIS_HANDLE *miniport_handle);
/* Only after Take and external quiescence of all entrants. */
VOID KvpPauseTicketDestroy(KVP_PAUSE_TICKET_LAB *ticket);
#endif
