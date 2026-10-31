#include "ndis_queue_lab.h"
#include <assert.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>

#define WORKERS 8
static KVP_NDIS_QUEUE *queue;
static atomic_int entered;
static void *worker(void *arg) {
    UCHAR frame[KVP_NDIS_FRAME_MIN] = {0x42};
    NET_BUFFER buffer = {sizeof(frame), frame, NULL};
    ULONG length;
    NDIS_STATUS status;
    int is_producer = *(int *)arg;
    atomic_fetch_add(&entered, 1);
    for (;;) {
        if (is_producer) status = KvpNdisQueuePushNetBuffer(queue, &buffer);
        else status = KvpNdisQueuePop(queue, frame, sizeof(frame), &length);
        if (status == NDIS_STATUS_PAUSED) break;
        assert(status == NDIS_STATUS_SUCCESS || status == NDIS_STATUS_RESOURCES ||
               status == NDIS_STATUS_FAILURE);
        sched_yield();
    }
    return NULL;
}
int main(void) {
    pthread_t threads[WORKERS];
    int roles[WORKERS], i;
    UCHAR frame[KVP_NDIS_FRAME_MIN] = {0x42};
    NET_BUFFER buffer = {sizeof(frame), frame, NULL};
    ULONG length, slot;
    queue = KvpNdisQueueCreate(); assert(queue != NULL);
    for (i = 0; i < WORKERS; ++i) {
        roles[i] = i % 2;
        assert(pthread_create(&threads[i], NULL, worker, &roles[i]) == 0);
    }
    while (atomic_load(&entered) != WORKERS) sched_yield();
    KvpNdisQueueClose(queue);
    KvpNdisQueueClose(queue);
    for (i = 0; i < WORKERS; ++i) assert(pthread_join(threads[i], NULL) == 0);
    assert(queue->count == 0 && queue->head == 0);
    for (slot = 0; slot < KVP_NDIS_QUEUE_CAPACITY; ++slot) assert(queue->slots[slot].length == 0 && queue->slots[slot].bytes[0] == 0);
    assert(KvpNdisQueuePushNetBuffer(queue, &buffer) == NDIS_STATUS_PAUSED);
    assert(KvpNdisQueuePop(queue, frame, sizeof(frame), &length) == NDIS_STATUS_PAUSED && length == 0);
    KvpNdisQueueClear(queue);
    assert(KvpNdisQueuePushNetBuffer(queue, &buffer) == NDIS_STATUS_PAUSED);
    KvpNdisQueueDestroy(queue);
    puts("LAB_ONLY: fermeture concurrente de la file testée");
    return 0;
}
