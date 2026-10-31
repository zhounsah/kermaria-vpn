#include "ndis_queue_lab.h"
#include <assert.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>

#define FRAMES 10000
static KVP_NDIS_QUEUE *queue;
static atomic_int consumed;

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
    ULONG length;
    queue = KvpNdisQueueCreate(); assert(queue != NULL);
    assert(KvpNdisQueuePushNetBuffer(queue, &buffer) == NDIS_STATUS_SUCCESS);
    assert(KvpNdisQueuePop(queue, frame, 1, &length) == NDIS_STATUS_BUFFER_TOO_SHORT);
    assert(length == KVP_NDIS_FRAME_MIN);
    KvpNdisQueueClear(queue);
    assert(KvpNdisQueuePop(queue, frame, sizeof(frame), &length) == NDIS_STATUS_FAILURE);
    assert(!pthread_create(&p1, NULL, producer, NULL)); assert(!pthread_create(&p2, NULL, producer, NULL));
    assert(!pthread_create(&c1, NULL, consumer, NULL)); assert(!pthread_create(&c2, NULL, consumer, NULL));
    assert(!pthread_join(p1, NULL)); assert(!pthread_join(p2, NULL));
    assert(!pthread_join(c1, NULL)); assert(!pthread_join(c2, NULL));
    assert(atomic_load(&consumed) == FRAMES * 2);
    KvpNdisQueueDestroy(queue);
    puts("LAB_ONLY: file NDIS simulée, saturation et accès concurrents testés");
    return 0;
}
