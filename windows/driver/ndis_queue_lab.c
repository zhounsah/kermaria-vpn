/* LAB_ONLY: deliberately disconnected from NDIS callbacks and IPC.
 * WDK compilation, IRQL, locking and lifetime review are outstanding. */
#include "ndis_queue_lab.h"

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
    ULONG count = 0, copied = 0, length, index, i;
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
    NdisAcquireSpinLock(&queue->lock);
    if (queue->closed) status = NDIS_STATUS_PAUSED;
    else if (queue->staging >= KVP_NDIS_MAX_STAGING ||
             count > KVP_NDIS_QUEUE_CAPACITY - queue->count) status = NDIS_STATUS_RESOURCES;
    else { ++queue->staging; epoch = queue->epoch; }
    NdisReleaseSpinLock(&queue->lock);
    if (status != NDIS_STATUS_SUCCESS) return status;

    staging = (KVP_NDIS_SLOT *)ExAllocatePool2(POOL_FLAG_NON_PAGED,
                                               count * sizeof(*staging), KVP_STAGING_TAG);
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
        else if (count > KVP_NDIS_QUEUE_CAPACITY - queue->count) status = NDIS_STATUS_RESOURCES;
        else {
            for (i = 0; i < count; ++i) {
                index = (queue->head + queue->count + i) % KVP_NDIS_QUEUE_CAPACITY;
                NdisMoveMemory(&queue->slots[index], &staging[i], sizeof(staging[i]));
            }
            queue->count += count;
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
        if (tuple && (slot->trial_number!=number || !KvpTrialTupleEqual(&slot->trial_tuple,tuple))) {
            /* The caller owns a CURRENT effect. An unmatched head belongs to
             * an old generation/lease, never hand it out or stall forever.
             * Purge the epoch, including any in-flight staging batch. Active
             * KVR1 is still denied; a future renewal may drop queued copies. */
            if(queue->epoch==~(ULONG64)0) queue->closed=1; else ++queue->epoch;
            NdisZeroMemory(queue->slots,sizeof(queue->slots)); queue->head=0; queue->count=0;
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
    NdisReleaseSpinLock(&queue->lock);
}
