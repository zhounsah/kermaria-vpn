/* LAB_ONLY: deliberately disconnected from NDIS callbacks and IPC.
 * WDK compilation, IRQL, locking and lifetime review are outstanding. */
#include "ndis_queue_lab.h"

#define KVP_QUEUE_TAG 'qPvK'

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
    if (length < KVP_NDIS_FRAME_MIN || length > KVP_NDIS_FRAME_MAX)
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
            slot->length = length;
            ++queue->count;
        }
    }
    NdisReleaseSpinLock(&queue->lock);
    return status;
}

NDIS_STATUS KvpNdisQueuePop(KVP_NDIS_QUEUE *queue, UCHAR *destination,
                            ULONG capacity, ULONG *length)
{
    KVP_NDIS_SLOT *slot;
    NDIS_STATUS status = NDIS_STATUS_SUCCESS;
    if (queue == NULL || destination == NULL || length == NULL)
        return NDIS_STATUS_INVALID_DATA;
    *length = 0;
    NdisAcquireSpinLock(&queue->lock);
    if (queue->closed) {
        status = NDIS_STATUS_PAUSED;
    } else if (queue->count == 0) {
        status = NDIS_STATUS_FAILURE;
    } else {
        slot = &queue->slots[queue->head];
        *length = slot->length;
        if (capacity < slot->length) {
            status = NDIS_STATUS_BUFFER_TOO_SHORT;
        } else {
            NdisMoveMemory(destination, slot->bytes, slot->length);
            NdisZeroMemory(slot, sizeof(*slot));
            queue->head = (queue->head + 1) % KVP_NDIS_QUEUE_CAPACITY;
            --queue->count;
        }
    }
    NdisReleaseSpinLock(&queue->lock);
    return status;
}

VOID KvpNdisQueueClear(KVP_NDIS_QUEUE *queue)
{
    if (queue == NULL) return;
    NdisAcquireSpinLock(&queue->lock);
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
