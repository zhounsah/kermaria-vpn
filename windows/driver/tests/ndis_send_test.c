#include "ndis_send_lab.h"
#include <assert.h>
#include <stdio.h>
int main(void) {
    UCHAR bytes[KVP_NDIS_FRAME_MIN] = {1}, out[KVP_NDIS_FRAME_MAX];
    NET_BUFFER second = {sizeof(bytes), bytes, NULL};
    NET_BUFFER first = {sizeof(bytes), bytes, NULL};
    NET_BUFFER_LIST list = {&first, NULL, 0};
    NET_BUFFER_LIST next_list = {&second, NULL, 0};
    KVP_NDIS_QUEUE *queue = KvpNdisQueueCreate();
    ULONG size, i;
    assert(queue != NULL);
    list.next = &next_list;
    KvpNdisRejectSendChain(&list);
    assert(list.status == NDIS_STATUS_PAUSED && next_list.status == NDIS_STATUS_PAUSED);
    assert(list.next == &next_list && next_list.next == NULL);
    KvpNdisRejectSendChain(NULL);
    list.next = NULL;
    assert(KvpNdisEnqueueSingleNbl(queue, &list, 0) == NDIS_STATUS_PAUSED);
    assert(queue->count == 0);
    first.next = &second;
    assert(KvpNdisEnqueueSingleNbl(queue, &list, 1) == NDIS_STATUS_NOT_SUPPORTED);
    assert(queue->count == 0);
    first.next = NULL;
    list.next = &next_list;
    assert(KvpNdisEnqueueSingleNbl(queue, &list, 1) == NDIS_STATUS_NOT_SUPPORTED);
    assert(queue->count == 0);
    list.next = NULL;
    for (i = 0; i < KVP_NDIS_QUEUE_CAPACITY; ++i)
        assert(KvpNdisEnqueueSingleNbl(queue, &list, 1) == NDIS_STATUS_SUCCESS);
    assert(KvpNdisEnqueueSingleNbl(queue, &list, 1) == NDIS_STATUS_RESOURCES);
    assert(KvpNdisQueuePop(queue, out, sizeof(out), &size) == NDIS_STATUS_SUCCESS);
    assert(size == sizeof(bytes) && out[0] == 1);
    KvpNdisQueueClose(queue);
    assert(KvpNdisEnqueueSingleNbl(queue, &list, 1) == NDIS_STATUS_PAUSED);
    assert(KvpNdisQueuePop(queue, out, sizeof(out), &size) == NDIS_STATUS_PAUSED);
    assert(size == 0);
    KvpNdisQueueDestroy(queue);
    puts("LAB_ONLY: admission TX simulée testée");
    return 0;
}
