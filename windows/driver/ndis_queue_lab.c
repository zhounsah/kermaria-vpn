/* LAB_ONLY: deliberately disconnected from NDIS callbacks and IPC.
 * WDK compilation, IRQL, locking and lifetime review are outstanding. */
#include "ndis_queue_lab.h"

#if defined(KVP_DATA_V2) && KVP_DATA_V2
#include "kvp_data_v2_lab.h"
#include "kvp_notification_lab.h"
static VOID KvpQueueSignal(KVP_NDIS_QUEUE *q) {
    if (q->notification_event) { KvpEventSignalLab(q->notification_event); ++q->counters[KvpV2TxNotifySignals]; }
}
static VOID KvpQueuePublished(KVP_NDIS_QUEUE *q, ULONG n) {
    q->counters[KvpV2TxProduced] += n;
    if (q->count > q->counters[KvpV2TxHighWater]) q->counters[KvpV2TxHighWater] = q->count;
    KvpQueueSignal(q);
}
static VOID KvpQueueEmptyReset(KVP_NDIS_QUEUE *q) {
    if (!q->count && q->notification_event) KvpEventResetLab(q->notification_event);
}
#endif
#define KVP_QUEUE_TAG 'qPvK'
#define KVP_STAGING_TAG 'sPvK'

/* Only the two standard VLAN TPIDs are classified here; LLC length fields
 * and ordinary EtherTypes are left intact. This is an access-mode TX policy. */
static int KvpNdisHasStandardVlanTag(const UCHAR *frame)
{
    return (frame[12] == 0x81 && frame[13] == 0x00) ||
           (frame[12] == 0x88 && frame[13] == 0xa8);
}
static int KvpNdisUnsupportedTxMetadata(PNET_BUFFER_LIST list)
{
    NDIS_TCP_IP_CHECKSUM_NET_BUFFER_LIST_INFO checksum;
    checksum.Value = NET_BUFFER_LIST_INFO(list,TcpIpChecksumNetBufferListInfo);
    if (NET_BUFFER_LIST_INFO(list,Ieee8021QNetBufferListInfo) != NULL ||
        checksum.Transmit.TcpChecksum || checksum.Transmit.UdpChecksum ||
        checksum.Transmit.IpHeaderChecksum ||
        NET_BUFFER_LIST_INFO(list,TcpLargeSendNetBufferListInfo) != NULL ||
        NET_BUFFER_LIST_INFO(list,IPsecOffloadV1NetBufferListInfo) != NULL) return 1;
#if defined(NDIS_SUPPORT_NDIS620) && NDIS_SUPPORT_NDIS620
    if (NET_BUFFER_LIST_INFO(list,IPsecOffloadV2NetBufferListInfo) != NULL ||
        NET_BUFFER_LIST_INFO(list,IPsecOffloadV2TunnelNetBufferListInfo) != NULL ||
        NET_BUFFER_LIST_INFO(list,IPsecOffloadV2HeaderNetBufferListInfo) != NULL) return 1;
#endif
#if defined(NDIS_SUPPORT_NDIS680) && NDIS_SUPPORT_NDIS680
    if (NET_BUFFER_LIST_INFO(list,UdpSegmentationOffloadInfo) != NULL) return 1;
#endif
    return 0;
}

KVP_NDIS_QUEUE *KvpNdisQueueCreate(VOID)
{
    KVP_NDIS_QUEUE *queue = (KVP_NDIS_QUEUE *)ExAllocatePool2(
        POOL_FLAG_NON_PAGED, sizeof(KVP_NDIS_QUEUE), KVP_QUEUE_TAG);
    if (queue == NULL) return NULL;
    NdisZeroMemory(queue, sizeof(*queue));
    NdisAllocateSpinLock(&queue->lock);
    return queue;
}

VOID KvpNdisQueueDestroy(KVP_NDIS_QUEUE *queue)
{
    if (queue == NULL) return;
    /* All producers and consumers must have stopped before this call. */
#if defined(KVP_DATA_V2) && KVP_DATA_V2
    KvpNdisQueueClearNotification(queue, NULL);
#endif
    NdisFreeSpinLock(&queue->lock);
    NdisZeroMemory(queue, sizeof(*queue));
    ExFreePoolWithTag(queue, KVP_QUEUE_TAG);
}

NDIS_STATUS KvpNdisQueuePushNetBuffer(KVP_NDIS_QUEUE *queue, PNET_BUFFER buffer)
{
    ULONG length, index;
    KVP_NDIS_SLOT *slot;
    PVOID source;
    NDIS_STATUS status = NDIS_STATUS_SUCCESS;
    if (queue == NULL || buffer == NULL) return NDIS_STATUS_INVALID_DATA;
    length = NET_BUFFER_DATA_LENGTH(buffer);
    if (length < KVP_NDIS_FRAME_MIN || length > KVP_NDIS_TX_FRAME_MAX)
        return NDIS_STATUS_INVALID_LENGTH;
    NdisAcquireSpinLock(&queue->lock);
    if (queue->closed) {
        status = NDIS_STATUS_PAUSED;
    } else if (queue->count >= KVP_NDIS_QUEUE_CAPACITY) {
        status = NDIS_STATUS_RESOURCES;
#if defined(KVP_DATA_V2) && KVP_DATA_V2
        ++queue->counters[KvpV2TxFullDrops];
#endif
    } else {
        index = (queue->head + queue->count) % KVP_NDIS_QUEUE_CAPACITY;
        slot = &queue->slots[index];
        source = NdisGetDataBuffer(buffer, length, slot->bytes, 1, 0);
        if (source == NULL) {
            NdisZeroMemory(slot, sizeof(*slot));
            status = NDIS_STATUS_RESOURCES;
        } else {
            if (source != slot->bytes) NdisMoveMemory(slot->bytes, source, length);
            if (KvpNdisHasStandardVlanTag(slot->bytes)) {
                NdisZeroMemory(slot, sizeof(*slot));
                status = NDIS_STATUS_NOT_SUPPORTED;
            } else {
                slot->length = length;
                ++queue->count;
#if defined(KVP_DATA_V2) && KVP_DATA_V2
                KvpQueuePublished(queue, 1);
#endif
            }
        }
    }
    NdisReleaseSpinLock(&queue->lock);
    return status;
}

static NDIS_STATUS KvpNdisQueuePushNblImpl(KVP_NDIS_QUEUE *queue, PNET_BUFFER_LIST list
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
    , const KVP_LINK_TUPLE_TRIAL_LAB *tuple, ULONG64 number
#endif
    )
{
    PNET_BUFFER buffer;
    ULONG count = 0, copied = 0, length = 0, index, i;
    ULONG64 epoch = 0;
    KVP_NDIS_SLOT *staging;
    PVOID source;
    NDIS_STATUS status = NDIS_STATUS_SUCCESS;
    if (queue == NULL || list == NULL) return NDIS_STATUS_INVALID_DATA;
    if (KvpNdisUnsupportedTxMetadata(list)) return NDIS_STATUS_NOT_SUPPORTED;
    buffer = NET_BUFFER_LIST_FIRST_NB(list);
    if (buffer == NULL) return NDIS_STATUS_INVALID_DATA;
    /* Bound traversal also prevents an accidental cyclic chain from hanging. */
    for (; buffer != NULL; buffer = NET_BUFFER_NEXT_NB(buffer)) {
        if (++count > KVP_NDIS_QUEUE_CAPACITY) return NDIS_STATUS_RESOURCES;
        length = NET_BUFFER_DATA_LENGTH(buffer);
        if (length < KVP_NDIS_ETHERNET_HEADER_SIZE || length > KVP_NDIS_TX_FRAME_MAX)
            return NDIS_STATUS_INVALID_LENGTH;
    }
#if defined(KVP_DATA_V2) && KVP_DATA_V2 && KVP_DATA_V2_TX_FASTPATH
    /* Singleton: validate and copy into the unpublished ring slot under lock. */
    if (count == 1) {
        KVP_NDIS_SLOT *slot;
        buffer = NET_BUFFER_LIST_FIRST_NB(list);
        NdisAcquireSpinLock(&queue->lock);
        if (queue->closed) status = NDIS_STATUS_PAUSED;
        else if (queue->count == KVP_NDIS_QUEUE_CAPACITY) {
            ++queue->counters[KvpV2TxFullDrops]; status = NDIS_STATUS_RESOURCES;
        } else if (buffer == NULL || NET_BUFFER_NEXT_NB(buffer) != NULL ||
                   NET_BUFFER_DATA_LENGTH(buffer) != length) status = NDIS_STATUS_INVALID_DATA;
        else {
            index = (queue->head + queue->count) % KVP_NDIS_QUEUE_CAPACITY;
            slot = &queue->slots[index];
            NdisZeroMemory(slot, sizeof(*slot));
            source = NdisGetDataBuffer(buffer, length, slot->bytes, 1, 0);
            if (!source) status = NDIS_STATUS_RESOURCES;
            else {
                if (source != slot->bytes) NdisMoveMemory(slot->bytes, source, length);
                if (KvpNdisHasStandardVlanTag(slot->bytes)) status = NDIS_STATUS_NOT_SUPPORTED;
                else {
                    slot->length = length < KVP_NDIS_FRAME_MIN ? KVP_NDIS_FRAME_MIN : length;
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
                    if (tuple) { slot->trial_tuple = *tuple; slot->trial_number = number; }
#endif
                    ++queue->count; KvpQueuePublished(queue, 1);
                }
            }
            if (status != NDIS_STATUS_SUCCESS) NdisZeroMemory(slot, sizeof(*slot));
        }
        NdisReleaseSpinLock(&queue->lock);
        return status;
    }
#endif
    NdisAcquireSpinLock(&queue->lock);
    if (queue->closed) status = NDIS_STATUS_PAUSED;
    else if (queue->staging >= KVP_NDIS_MAX_STAGING ||
             count > KVP_NDIS_QUEUE_CAPACITY - queue->count) {
#if defined(KVP_DATA_V2) && KVP_DATA_V2
        if (queue->staging >= KVP_NDIS_MAX_STAGING) ++queue->counters[KvpV2TxStagingBusy];
        else ++queue->counters[KvpV2TxFullDrops];
#endif
        status = NDIS_STATUS_RESOURCES;
    }
    else { ++queue->staging; epoch = queue->epoch; }
    NdisReleaseSpinLock(&queue->lock);
    if (status != NDIS_STATUS_SUCCESS) return status;

    staging = (KVP_NDIS_SLOT *)ExAllocatePool2(POOL_FLAG_NON_PAGED,
                                               count * sizeof(*staging), KVP_STAGING_TAG);
#if defined(KVP_DATA_V2) && KVP_DATA_V2
    NdisAcquireSpinLock(&queue->lock);
    if (staging) ++queue->counters[KvpV2TxStagingAllocations];
    else ++queue->counters[KvpV2TxAllocationFailures];
    NdisReleaseSpinLock(&queue->lock);
#endif
    if (staging == NULL) status = NDIS_STATUS_RESOURCES;
    else {
        NdisZeroMemory(staging, count * sizeof(*staging));
        for (buffer = NET_BUFFER_LIST_FIRST_NB(list); buffer != NULL;
             buffer = NET_BUFFER_NEXT_NB(buffer)) {
            /* The second traversal must not escape the reserved staging batch. */
            if (copied >= count) { status = NDIS_STATUS_INVALID_DATA; break; }
            length = NET_BUFFER_DATA_LENGTH(buffer);
            if (length < KVP_NDIS_ETHERNET_HEADER_SIZE || length > KVP_NDIS_TX_FRAME_MAX) {
                status = NDIS_STATUS_INVALID_LENGTH; break;
            }
            source = NdisGetDataBuffer(buffer, length, staging[copied].bytes, 1, 0);
            if (source == NULL) { status = NDIS_STATUS_RESOURCES; break; }
            if (source != staging[copied].bytes)
                NdisMoveMemory(staging[copied].bytes, source, length);
            if (KvpNdisHasStandardVlanTag(staging[copied].bytes)) {
                status = NDIS_STATUS_NOT_SUPPORTED; break;
            }
            /* Staging is zeroed: Ethernet padding never exposes pool bytes. */
            staging[copied].length = length < KVP_NDIS_FRAME_MIN ? KVP_NDIS_FRAME_MIN : length;
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
            if (tuple) { staging[copied].trial_tuple=*tuple; staging[copied].trial_number=number; }
#endif
            ++copied;
        }
    }
    NdisAcquireSpinLock(&queue->lock);
    /* Inconsistent traversals must never publish uninitialized queue entries. */
    if (status == NDIS_STATUS_SUCCESS && copied != count) status = NDIS_STATUS_INVALID_DATA;
    if (status == NDIS_STATUS_SUCCESS) {
        if (queue->closed || queue->epoch != epoch) status = NDIS_STATUS_PAUSED;
        else if (count > KVP_NDIS_QUEUE_CAPACITY - queue->count) {
#if defined(KVP_DATA_V2) && KVP_DATA_V2
            ++queue->counters[KvpV2TxFullDrops];
#endif
            status = NDIS_STATUS_RESOURCES;
        }
        else {
            for (i = 0; i < count; ++i) {
                index = (queue->head + queue->count + i) % KVP_NDIS_QUEUE_CAPACITY;
                NdisMoveMemory(&queue->slots[index], &staging[i], sizeof(staging[i]));
            }
            queue->count += count;
#if defined(KVP_DATA_V2) && KVP_DATA_V2
            KvpQueuePublished(queue, count);
#endif
        }
    }
    --queue->staging;
    NdisReleaseSpinLock(&queue->lock);
    if (staging != NULL) {
        NdisZeroMemory(staging, count * sizeof(*staging));
        ExFreePoolWithTag(staging, KVP_STAGING_TAG);
    }
    return status;
}

NDIS_STATUS KvpNdisQueuePushNbl(KVP_NDIS_QUEUE *queue, PNET_BUFFER_LIST list)
{
    return KvpNdisQueuePushNblImpl(queue,list
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
        ,NULL,0
#endif
        );
}
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
NDIS_STATUS KvpNdisQueuePushNblTrial(KVP_NDIS_QUEUE *queue, PNET_BUFFER_LIST list,
    const KVP_LINK_TUPLE_TRIAL_LAB *tuple, ULONG64 number)
{
    if (!tuple || !number) return NDIS_STATUS_INVALID_DATA;
    return KvpNdisQueuePushNblImpl(queue,list,tuple,number);
}
#endif

NDIS_STATUS KvpNdisQueuePop(KVP_NDIS_QUEUE *queue, UCHAR *destination,
                            ULONG capacity, ULONG *length)
{
    switch (KvpNdisQueueTryPop(queue, destination, capacity, length)) {
    case KVP_QUEUE_POP_FRAME: return NDIS_STATUS_SUCCESS;
    case KVP_QUEUE_POP_EMPTY: return NDIS_STATUS_FAILURE;
    case KVP_QUEUE_POP_SHORT: return NDIS_STATUS_BUFFER_TOO_SHORT;
    case KVP_QUEUE_POP_CLOSED: return NDIS_STATUS_PAUSED;
    default: return NDIS_STATUS_INVALID_DATA;
    }
}

static KVP_QUEUE_POP_RESULT_LAB KvpNdisQueueTryPopImpl(KVP_NDIS_QUEUE *queue, UCHAR *destination,
    ULONG capacity, ULONG *length
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
    , const KVP_LINK_TUPLE_TRIAL_LAB *tuple, ULONG64 number
#endif
    )
{
    KVP_NDIS_SLOT *slot;
    KVP_QUEUE_POP_RESULT_LAB result = KVP_QUEUE_POP_FRAME;
    if (queue == NULL || destination == NULL || length == NULL)
        return KVP_QUEUE_POP_INVALID;
    *length = 0;
    NdisAcquireSpinLock(&queue->lock);
    if (queue->closed) {
        result = KVP_QUEUE_POP_CLOSED;
    } else if (queue->count == 0) {
        result = KVP_QUEUE_POP_EMPTY;
    } else {
        slot = &queue->slots[queue->head];
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
        if (tuple && (slot->trial_number!=number || !slot->trial_tuple.deadline || !tuple->deadline ||
                      !KvpTrialTupleSameIdentity(&slot->trial_tuple,tuple))) {
            /* The caller owns a CURRENT effect. An unmatched head belongs to
             * an old generation/lease, never hand it out or stall forever.
             * Purge the epoch, including any in-flight staging batch.
             * The slot deadline is metadata, not authority: the caller's
             * effect is validated against the live lease and owner. Compare
             * identity and admission only. Deadlines may differ either way:
             * a consumer can acquire its effect before KVR1 while a producer
             * enqueues after it, or a queued copy can predate the consumer. */
            if(queue->epoch==~(ULONG64)0) queue->closed=1; else ++queue->epoch;
            NdisZeroMemory(queue->slots,sizeof(queue->slots)); queue->head=0; queue->count=0;
#if defined(KVP_DATA_V2) && KVP_DATA_V2
            KvpQueueSignal(queue);
#endif
            NdisReleaseSpinLock(&queue->lock); return KVP_QUEUE_POP_INVALID;
        }
#endif
        *length = slot->length;
        if (capacity < slot->length) {
            result = KVP_QUEUE_POP_SHORT;
        } else {
            NdisMoveMemory(destination, slot->bytes, slot->length);
            NdisZeroMemory(slot, sizeof(*slot));
            queue->head = (queue->head + 1) % KVP_NDIS_QUEUE_CAPACITY;
            --queue->count;
#if defined(KVP_DATA_V2) && KVP_DATA_V2
            ++queue->counters[KvpV2TxConsumed]; KvpQueueEmptyReset(queue);
#endif
        }
    }
    NdisReleaseSpinLock(&queue->lock);
    return result;
}

KVP_QUEUE_POP_RESULT_LAB KvpNdisQueueTryPop(KVP_NDIS_QUEUE *queue, UCHAR *destination,
    ULONG capacity, ULONG *length)
{
    return KvpNdisQueueTryPopImpl(queue,destination,capacity,length
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
        ,NULL,0
#endif
        );
}
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
KVP_QUEUE_POP_RESULT_LAB KvpNdisQueueTryPopTrial(KVP_NDIS_QUEUE *queue, UCHAR *destination,
    ULONG capacity, ULONG *length, const KVP_LINK_TUPLE_TRIAL_LAB *tuple, ULONG64 number)
{
    if (!tuple || !number) { if(length) *length=0; return KVP_QUEUE_POP_INVALID; }
    return KvpNdisQueueTryPopImpl(queue,destination,capacity,length,tuple,number);
}
#endif

VOID KvpNdisQueueClear(KVP_NDIS_QUEUE *queue)
{
    if (queue == NULL) return;
    NdisAcquireSpinLock(&queue->lock);
    if (queue->epoch == ~(ULONG64)0) queue->closed = 1;
    else ++queue->epoch;
    NdisZeroMemory(queue->slots, sizeof(queue->slots));
    queue->head = 0;
    queue->count = 0;
#if defined(KVP_DATA_V2) && KVP_DATA_V2
    KvpQueueSignal(queue);
#endif
    NdisReleaseSpinLock(&queue->lock);
}

VOID KvpNdisQueueClose(KVP_NDIS_QUEUE *queue)
{
    if (queue == NULL) return;
    NdisAcquireSpinLock(&queue->lock);
    queue->closed = 1;
    NdisZeroMemory(queue->slots, sizeof(queue->slots));
    queue->head = 0;
    queue->count = 0;
#if defined(KVP_DATA_V2) && KVP_DATA_V2
    KvpQueueSignal(queue);
#endif
    NdisReleaseSpinLock(&queue->lock);
}

#if defined(KVP_DATA_V2) && KVP_DATA_V2
int KvpNdisQueueSetNotification(KVP_NDIS_QUEUE *q, PVOID event, PVOID owner, ULONG64 generation)
{
    PVOID old = NULL; int ok = 0;
    if (!q || !event || !owner || !generation) return 0;
    NdisAcquireSpinLock(&q->lock);
    if (!q->closed && (!q->notification_owner || q->notification_owner == owner)) {
        old = q->notification_event;
        if (old) KvpQueueSignal(q);
        q->notification_event = event; q->notification_owner = owner; q->notification_generation = generation;
        if (q->count || old == event) KvpQueueSignal(q); else KvpEventResetLab(event);
        ok = 1;
    }
    NdisReleaseSpinLock(&q->lock);
    if (old) KvpEventReleaseLab(old);
    return ok;
}
VOID KvpNdisQueueClearNotification(KVP_NDIS_QUEUE *q, PVOID owner)
{
    PVOID old = NULL;
    if (!q) return;
    NdisAcquireSpinLock(&q->lock);
    if (!owner || q->notification_owner == owner) {
        old = q->notification_event;
        if (old) KvpQueueSignal(q);
        q->notification_event = NULL; q->notification_owner = NULL; q->notification_generation = 0;
    }
    NdisReleaseSpinLock(&q->lock);
    if (old) KvpEventReleaseLab(old);
}
VOID QueueStatsSnapshot(KVP_NDIS_QUEUE *q, ULONG64 counters[32])
{
    if (!q || !counters) return;
    NdisAcquireSpinLock(&q->lock);
    NdisMoveMemory(counters, q->counters, sizeof(q->counters));
    counters[KvpV2TxDepth] = q->count;
    NdisReleaseSpinLock(&q->lock);
}
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
KVP_QUEUE_POP_RESULT_LAB KvpNdisQueueTryPopBatchTrial(KVP_NDIS_QUEUE *q, UCHAR *dst,
    ULONG capacity, ULONG max_frames, ULONG *count, ULONG *bytes,
    const KVP_LINK_TUPLE_TRIAL_LAB *tuple, ULONG64 number)
{
    ULONG n = 0, used = 0, i, len; KVP_NDIS_SLOT *slot;
    KVP_QUEUE_POP_RESULT_LAB result = KVP_QUEUE_POP_FRAME;
    if (count) *count = 0;
    if (bytes) *bytes = 0;
    if (!q || !dst || !count || !bytes || !tuple || !number || !tuple->deadline ||
        !max_frames || max_frames > KVP_DATA_V2_MAX_FRAMES) return KVP_QUEUE_POP_INVALID;
    NdisAcquireSpinLock(&q->lock);
    if (q->closed) result = KVP_QUEUE_POP_CLOSED;
    else if (!q->count) { KvpQueueEmptyReset(q); result = KVP_QUEUE_POP_EMPTY; }
    else {
        /* Validate every frame selected for publication before copying any. */
        for (i = 0; i < q->count && i < max_frames; ++i) {
            slot = &q->slots[(q->head + i) % KVP_NDIS_QUEUE_CAPACITY];
            len = slot->length;
            if (slot->trial_number != number || !slot->trial_tuple.deadline ||
                !KvpTrialTupleSameIdentity(&slot->trial_tuple, tuple) ||
                len < KVP_NDIS_FRAME_MIN || len > KVP_NDIS_TX_FRAME_MAX) {
                if (q->epoch == ~(ULONG64)0) q->closed = 1; else ++q->epoch;
                NdisZeroMemory(q->slots, sizeof(q->slots)); q->head = q->count = 0;
                KvpQueueSignal(q); result = KVP_QUEUE_POP_INVALID; break;
            }
            if (capacity - used < 4u || len > capacity - used - 4u) {
                if (!n) result = KVP_QUEUE_POP_SHORT;
                break;
            }
            used += 4u + len; ++n;
        }
        if (result == KVP_QUEUE_POP_FRAME) {
            used = 0;
            for (i = 0; i < n; ++i) {
                slot = &q->slots[q->head]; len = slot->length;
                dst[used] = (UCHAR)len; dst[used+1] = (UCHAR)(len >> 8);
                dst[used+2] = (UCHAR)(len >> 16); dst[used+3] = (UCHAR)(len >> 24);
                NdisMoveMemory(dst + used + 4, slot->bytes, len); used += 4 + len;
                NdisZeroMemory(slot, sizeof(*slot)); q->head = (q->head + 1) % KVP_NDIS_QUEUE_CAPACITY; --q->count;
            }
            q->counters[KvpV2TxConsumed] += n; *count = n; *bytes = used;
            KvpQueueEmptyReset(q);
        }
    }
    NdisReleaseSpinLock(&q->lock); return result;
}
#endif
#endif
