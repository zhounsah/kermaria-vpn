#ifndef KVP_NDIS_RX_DETACHED_LAB_H
#define KVP_NDIS_RX_DETACHED_LAB_H
/* LAB_ONLY queue model. Not wired to NDIS, IPC, PnP or the build project. */
#include "kvp_ndis.h"
#define KVP_RX_DETACHED_CAPACITY 8u
#define KVP_RX_DETACHED_MIN 60u
#define KVP_RX_DETACHED_MAX 1514u

typedef struct _KVP_RX_DETACHED_TICKET {
    ULONG slot;
    ULONG64 serial;
} KVP_RX_DETACHED_TICKET;
typedef struct _KVP_RX_DETACHED_SLOT {
    ULONG state, length;
    ULONG64 serial, ready_order;
    UCHAR bytes[KVP_RX_DETACHED_MAX];
} KVP_RX_DETACHED_SLOT;
typedef struct _KVP_RX_DETACHED_QUEUE {
    NDIS_SPIN_LOCK lock;
    ULONG active;
    ULONG64 next_serial;
    int open, exhausted;
    KVP_RX_DETACHED_SLOT slots[KVP_RX_DETACHED_CAPACITY];
} KVP_RX_DETACHED_QUEUE;
/* Caller supplies nonpaged storage and serializes init/destroy with all users.
 * Methods run at <= DISPATCH_LEVEL with independent trusted buffers/tickets.
 * Frame storage is wiped at Stop/Take. No FILE_OBJECT or session is retained. */
VOID KvpRxDetachedInitialize(KVP_RX_DETACHED_QUEUE *queue);
VOID KvpRxDetachedDestroy(KVP_RX_DETACHED_QUEUE *queue);
/* Open requires a closed, drained queue. A new claim may be published only
 * after Stop returns zero active consumers and Open succeeds. */
NDIS_STATUS KvpRxDetachedOpen(KVP_RX_DETACHED_QUEUE *queue);
/* Stop closes admission and purges staged/ready frames. Already acquired
 * effects may finish; returned count is a snapshot, not a drainage wait. */
ULONG KvpRxDetachedStop(KVP_RX_DETACHED_QUEUE *queue);
/* Stage creates an invisible copy. The caller may Commit only after releasing
 * file/session references and completing its IRP. This precondition is not
 * checked by the queue and requires a separate lifetime-safe dispatch design. */
NDIS_STATUS KvpRxDetachedStage(KVP_RX_DETACHED_QUEUE *queue, const UCHAR *frame,
    ULONG length, KVP_RX_DETACHED_TICKET *ticket);
NDIS_STATUS KvpRxDetachedCommit(KVP_RX_DETACHED_QUEUE *queue,
    const KVP_RX_DETACHED_TICKET *ticket);
/* Cancellation removes a staged or ready frame, never an active effect. */
NDIS_STATUS KvpRxDetachedDiscard(KVP_RX_DETACHED_QUEUE *queue,
    const KVP_RX_DETACHED_TICKET *ticket);
/* Take picks the earliest committed ready frame. Consumer owns destination
 * storage. Keep ticket until exactly one Release.
 * Take reserves an effect; it may finish after Stop, before any next Open. */
NDIS_STATUS KvpRxDetachedTake(KVP_RX_DETACHED_QUEUE *queue, UCHAR *destination,
    ULONG capacity, ULONG *length, KVP_RX_DETACHED_TICKET *ticket);
/* Exact committed stage, used by a typed worker; no other slot may be taken. */
NDIS_STATUS KvpRxDetachedTakeExpected(KVP_RX_DETACHED_QUEUE *queue,
    const KVP_RX_DETACHED_TICKET *expected, UCHAR *destination,
    ULONG capacity, ULONG *length, KVP_RX_DETACHED_TICKET *ticket);
NDIS_STATUS KvpRxDetachedRelease(KVP_RX_DETACHED_QUEUE *queue,
    const KVP_RX_DETACHED_TICKET *ticket);
#endif
