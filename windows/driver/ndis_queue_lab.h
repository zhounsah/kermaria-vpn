#ifndef KVP_NDIS_QUEUE_LAB_H
#define KVP_NDIS_QUEUE_LAB_H

/* LAB_ONLY bounded copy queues. Preparatory trial producers are wired below
 * closed data gates; Windows callback lifetime is not qualified. */
#include "kvp_ndis.h"
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
#include "ndis_effect_trial_lab.h"
#endif

#define KVP_NDIS_FRAME_MIN 60u
#define KVP_NDIS_ETHERNET_HEADER_SIZE 14u
#define KVP_NDIS_FRAME_MAX 1518u
/* Maximum TX NDIS bytes without FCS, matching MTU 1500 + Ethernet header. */
#define KVP_NDIS_TX_FRAME_MAX 1514u
#ifndef KVP_NDIS_QUEUE_CAPACITY
#if defined(KVP_DATA_V2) && KVP_DATA_V2
#define KVP_NDIS_QUEUE_CAPACITY 256u
#else
#define KVP_NDIS_QUEUE_CAPACITY 8u
#endif
#endif
#define KVP_NDIS_MAX_STAGING 8u
/* Baseline instrumentee : definir a 0 pour conserver le staging singleton. */
#ifndef KVP_DATA_V2_TX_FASTPATH
#define KVP_DATA_V2_TX_FASTPATH 1
#endif

typedef struct _KVP_NDIS_SLOT {
    ULONG length;
    UCHAR bytes[KVP_NDIS_FRAME_MAX];
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
    KVP_LINK_TUPLE_TRIAL_LAB trial_tuple;
    ULONG64 trial_number;
#endif
} KVP_NDIS_SLOT;

typedef struct _KVP_NDIS_QUEUE {
    NDIS_SPIN_LOCK lock;
    ULONG head;
    ULONG count;
    ULONG staging;
    ULONG64 epoch;
    int closed;
#if defined(KVP_DATA_V2) && KVP_DATA_V2
    ULONG64 counters[32];
    PVOID notification_event, notification_owner;
    ULONG64 notification_generation;
#endif
    KVP_NDIS_SLOT slots[KVP_NDIS_QUEUE_CAPACITY];
} KVP_NDIS_QUEUE;

KVP_NDIS_QUEUE *KvpNdisQueueCreate(VOID);
/* Irreversibly closes admission and purges copies under the queue lock.
 * Callers must still keep the queue alive until all users have exited. */
VOID KvpNdisQueueClose(KVP_NDIS_QUEUE *queue);
/* Caller must first quiesce all users; no reference may remain. */
VOID KvpNdisQueueDestroy(KVP_NDIS_QUEUE *queue);
/* Raw trusted NET_BUFFER only: this cannot inspect NBL metadata. The caller
 * must validate its containing NBL first. The queue and buffer must be live. */
NDIS_STATUS KvpNdisQueuePushNetBuffer(KVP_NDIS_QUEUE *queue, PNET_BUFFER buffer);
/* Atomically copy all NET_BUFFERs from one NBL (at most queue capacity).
 * Frames of 14..59 bytes are padded with zeros to 60; <14 and >1514 fail.
 * The second traversal verifies length and reserved count again; a changed
 * NB chain fails closed and cannot publish a partial batch.
 * Access-mode TX rejects 802.1Q/802.1ad tags in bytes and nonzero 802.1Q OOB,
 * and unsupported checksum, LSO and applicable IPsec/USO offload requests.
 * NEXT_NBL is not traversed. No NBL or NET_BUFFER survives the call.
 * Call at <= DISPATCH_LEVEL with live nonpaged objects; the caller owns the
 * NBL exclusively and keeps the adapter/queue alive. Lifecycle, admission,
 * other unsupported metadata and advertised capabilities require review.
 * Temporary nonpaged staging is capped per queue; close can race staging and
 * prevents subsequent commit. Commit still copies under the spinlock and its
 * duration is not qualified. Pause requires externally drained producers. */
NDIS_STATUS KvpNdisQueuePushNbl(KVP_NDIS_QUEUE *queue, PNET_BUFFER_LIST list);
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
/* Call only with a current, independently pinned typed TX effect. Queued
 * copies retain opaque identity bytes, never session/file or NBL references. */
NDIS_STATUS KvpNdisQueuePushNblTrial(KVP_NDIS_QUEUE *queue, PNET_BUFFER_LIST list,
    const KVP_LINK_TUPLE_TRIAL_LAB *tuple, ULONG64 number);
#endif
/* Destination is trusted nonpaged kernel storage, never a user-mode pointer. */
NDIS_STATUS KvpNdisQueuePop(KVP_NDIS_QUEUE *queue, UCHAR *destination,
                            ULONG capacity, ULONG *length);
/* Typed variant distinguishes an empty queue from internal failure, with the
 * same all-or-nothing copy and non-consuming short-buffer behavior. */
typedef enum _KVP_QUEUE_POP_RESULT_LAB {
    KVP_QUEUE_POP_FRAME, KVP_QUEUE_POP_EMPTY, KVP_QUEUE_POP_SHORT,
    KVP_QUEUE_POP_CLOSED, KVP_QUEUE_POP_INVALID
} KVP_QUEUE_POP_RESULT_LAB;
KVP_QUEUE_POP_RESULT_LAB KvpNdisQueueTryPop(KVP_NDIS_QUEUE *queue, UCHAR *destination,
    ULONG capacity, ULONG *length);
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
KVP_QUEUE_POP_RESULT_LAB KvpNdisQueueTryPopTrial(KVP_NDIS_QUEUE *queue, UCHAR *destination,
    ULONG capacity, ULONG *length, const KVP_LINK_TUPLE_TRIAL_LAB *tuple, ULONG64 number);
#endif
#if defined(KVP_DATA_V2) && KVP_DATA_V2
/* An event reference transfers only on success; owner and generation must be live.
 * Clearing with NULL requires all users to be quiesced. */
int KvpNdisQueueSetNotification(KVP_NDIS_QUEUE *queue, PVOID event, PVOID owner, ULONG64 claim_generation);
VOID KvpNdisQueueClearNotification(KVP_NDIS_QUEUE *queue, PVOID owner);
VOID QueueStatsSnapshot(KVP_NDIS_QUEUE *queue, ULONG64 counters[32]);
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
KVP_QUEUE_POP_RESULT_LAB KvpNdisQueueTryPopBatchTrial(KVP_NDIS_QUEUE *queue, UCHAR *destination,
    ULONG capacity, ULONG max_frames, ULONG *count, ULONG *bytes,
    const KVP_LINK_TUPLE_TRIAL_LAB *tuple, ULONG64 number);
#endif
#endif
/* Purges queued copies and invalidates in-flight staging; does not drain
 * consumers which already popped a frame or protect object lifetime.
 * At epoch exhaustion closes permanently instead of wrapping. */
VOID KvpNdisQueueClear(KVP_NDIS_QUEUE *queue);
#endif
