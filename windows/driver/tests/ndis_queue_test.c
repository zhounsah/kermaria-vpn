#include "ndis_queue_lab.h"
#include <assert.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>

#define FRAMES 10000
static KVP_NDIS_QUEUE *queue;
static atomic_int consumed;
#ifdef KVP_STUB_FAILURE_INJECTION
int kvp_test_alloc_fail_after = -1;
#endif

static void *producer(void *unused) {
    UCHAR frame[KVP_NDIS_FRAME_MIN] = {0x42};
    NET_BUFFER buffer = {sizeof(frame), frame, NULL};
    int i;
    (void)unused;
    for (i = 0; i < FRAMES; ++i) {
        NDIS_STATUS status;
        do { status = KvpNdisQueuePushNetBuffer(queue, &buffer); if (status == NDIS_STATUS_RESOURCES) sched_yield(); } while (status == NDIS_STATUS_RESOURCES);
        assert(status == NDIS_STATUS_SUCCESS);
    }
    return NULL;
}
static void *consumer(void *unused) {
    UCHAR frame[KVP_NDIS_FRAME_MAX];
    ULONG length;
    int i;
    (void)unused;
    for (i = 0; i < FRAMES; ++i) {
        NDIS_STATUS status;
        do { status = KvpNdisQueuePop(queue, frame, sizeof(frame), &length); if (status == NDIS_STATUS_FAILURE) sched_yield(); } while (status == NDIS_STATUS_FAILURE);
        assert(status == NDIS_STATUS_SUCCESS && length == KVP_NDIS_FRAME_MIN && frame[0] == 0x42);
        atomic_fetch_add(&consumed, 1);
    }
    return NULL;
}
int main(void) {
    pthread_t p1, p2, c1, c2;
    UCHAR frame[KVP_NDIS_FRAME_MIN] = {0};
    NET_BUFFER buffer = {sizeof(frame), frame, NULL};
    UCHAR frame2[KVP_NDIS_FRAME_MIN] = {0x23};
    NET_BUFFER second = {sizeof(frame2), frame2, NULL};
    NET_BUFFER_LIST list = {&buffer, NULL, 0};
    ULONG i;
    ULONG length;
    UCHAR out[KVP_NDIS_FRAME_MAX];
    queue = KvpNdisQueueCreate(); assert(queue != NULL);
    assert(KvpNdisQueuePushNetBuffer(queue, &buffer) == NDIS_STATUS_SUCCESS);
    assert(KvpNdisQueuePop(queue, frame, 1, &length) == NDIS_STATUS_BUFFER_TOO_SHORT);
    assert(length == KVP_NDIS_FRAME_MIN);
    KvpNdisQueueClear(queue);
    assert(KvpNdisQueuePop(queue, frame, sizeof(frame), &length) == NDIS_STATUS_FAILURE);
    frame[0] = 0x12; buffer.next = &second;
    queue->staging = KVP_NDIS_MAX_STAGING;
    assert(KvpNdisQueuePushNbl(queue, &list) == NDIS_STATUS_RESOURCES);
    queue->staging = 0;
#ifdef KVP_STUB_FAILURE_INJECTION
    kvp_test_alloc_fail_after = 0;
    assert(KvpNdisQueuePushNbl(queue, &list) == NDIS_STATUS_RESOURCES);
    assert(queue->staging == 0 && queue->count == 0);
    kvp_test_alloc_fail_after = -1;
#endif
    assert(KvpNdisQueuePushNbl(queue, &list) == NDIS_STATUS_SUCCESS);
    assert(KvpNdisQueuePop(queue, frame, sizeof(frame), &length) == NDIS_STATUS_SUCCESS && frame[0] == 0x12);
    assert(KvpNdisQueuePop(queue, frame, sizeof(frame), &length) == NDIS_STATUS_SUCCESS && frame[0] == 0x23);
    second.data = NULL;
    assert(KvpNdisQueuePushNbl(queue, &list) == NDIS_STATUS_RESOURCES);
    assert(KvpNdisQueuePop(queue, frame, sizeof(frame), &length) == NDIS_STATUS_FAILURE);
    assert(queue->count == 0);
    second.data = frame2; second.length = KVP_NDIS_ETHERNET_HEADER_SIZE - 1;
    assert(KvpNdisQueuePushNbl(queue, &list) == NDIS_STATUS_INVALID_LENGTH);
    assert(queue->count == 0);
    second.length = KVP_NDIS_FRAME_MAX + 1;
    assert(KvpNdisQueuePushNbl(queue, &list) == NDIS_STATUS_INVALID_LENGTH);
    assert(queue->count == 0);
    second.length = KVP_NDIS_ETHERNET_HEADER_SIZE;
    for (i = 0; i < second.length; ++i) frame2[i] = (UCHAR)(i + 1);
    assert(KvpNdisQueuePushNbl(queue, &list) == NDIS_STATUS_SUCCESS);
    assert(KvpNdisQueuePop(queue, out, sizeof(out), &length) == NDIS_STATUS_SUCCESS && length == KVP_NDIS_FRAME_MIN);
    assert(KvpNdisQueuePop(queue, out, sizeof(out), &length) == NDIS_STATUS_SUCCESS && length == KVP_NDIS_FRAME_MIN);
    for (i = 0; i < second.length; ++i) assert(out[i] == frame2[i]);
    for (; i < KVP_NDIS_FRAME_MIN; ++i) assert(out[i] == 0);
    second.length = KVP_NDIS_FRAME_MIN - 1;
    frame2[second.length - 1] = 0xa5;
    assert(KvpNdisQueuePushNetBuffer(queue, &second) == NDIS_STATUS_INVALID_LENGTH);
    assert(KvpNdisQueuePushNbl(queue, &list) == NDIS_STATUS_SUCCESS);
    assert(KvpNdisQueuePop(queue, out, sizeof(out), &length) == NDIS_STATUS_SUCCESS);
    assert(KvpNdisQueuePop(queue, out, sizeof(out), &length) == NDIS_STATUS_SUCCESS && length == KVP_NDIS_FRAME_MIN);
    assert(out[58] == 0xa5 && out[59] == 0);
    second.length = sizeof(frame2); second.next = &buffer;
    assert(KvpNdisQueuePushNbl(queue, &list) == NDIS_STATUS_RESOURCES);
    assert(queue->count == 0);
    second.next = NULL;
    for (i = 0; i < KVP_NDIS_QUEUE_CAPACITY - 1; ++i)
        assert(KvpNdisQueuePushNetBuffer(queue, &buffer) == NDIS_STATUS_SUCCESS);
    assert(KvpNdisQueuePushNbl(queue, &list) == NDIS_STATUS_RESOURCES);
    assert(queue->count == KVP_NDIS_QUEUE_CAPACITY - 1);
    KvpNdisQueueClear(queue);
    list.first = NULL;
    assert(KvpNdisQueuePushNbl(queue, &list) == NDIS_STATUS_INVALID_DATA);
    list.first = &buffer; buffer.next = NULL;
    assert(!pthread_create(&p1, NULL, producer, NULL)); assert(!pthread_create(&p2, NULL, producer, NULL));
    assert(!pthread_create(&c1, NULL, consumer, NULL)); assert(!pthread_create(&c2, NULL, consumer, NULL));
    assert(!pthread_join(p1, NULL)); assert(!pthread_join(p2, NULL));
    assert(!pthread_join(c1, NULL)); assert(!pthread_join(c2, NULL));
    assert(atomic_load(&consumed) == FRAMES * 2);
    KvpNdisQueueDestroy(queue);
    puts("LAB_ONLY: file NDIS simulée, saturation et accès concurrents testés");
    return 0;
}
