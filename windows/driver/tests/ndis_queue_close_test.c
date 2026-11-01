#include "ndis_queue_lab.h"
#include <assert.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>

#define WORKERS 8
static KVP_NDIS_QUEUE *queue;
static atomic_int entered;
static pthread_mutex_t gate_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t gate_cond = PTHREAD_COND_INITIALIZER;
static int gate_entered, gate_release;
static PNET_BUFFER gated_buffer;
static NET_BUFFER_LIST *gated_list;
static NDIS_STATUS gated_status;

void kvp_test_before_get_data(PNET_BUFFER buffer) {
    if (buffer != gated_buffer) return;
    pthread_mutex_lock(&gate_lock);
    gate_entered = 1;
    pthread_cond_broadcast(&gate_cond);
    while (!gate_release) pthread_cond_wait(&gate_cond, &gate_lock);
    pthread_mutex_unlock(&gate_lock);
}
static void *staged_producer(void *unused) {
    (void)unused;
    gated_status = KvpNdisQueuePushNbl(queue, gated_list);
    return NULL;
}
static void wait_staged(void) {
    pthread_mutex_lock(&gate_lock);
    while (!gate_entered) pthread_cond_wait(&gate_cond, &gate_lock);
    pthread_mutex_unlock(&gate_lock);
}
static void resume_staged(void) {
    pthread_mutex_lock(&gate_lock); gate_release = 1;
    pthread_cond_broadcast(&gate_cond); pthread_mutex_unlock(&gate_lock);
}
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
    NET_BUFFER second = {sizeof(frame), frame, NULL};
    NET_BUFFER_LIST list = {&buffer, NULL, 0};
    pthread_t staged;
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
    /* Pause producer inside NdisGetDataBuffer: close must win publication. */
    queue = KvpNdisQueueCreate(); assert(queue != NULL);
    buffer.next = &second; gated_buffer = &buffer; gated_list = &list;
    assert(pthread_create(&staged, NULL, staged_producer, NULL) == 0);
    wait_staged(); KvpNdisQueueClose(queue); resume_staged();
    assert(pthread_join(staged, NULL) == 0);
    assert(gated_status == NDIS_STATUS_PAUSED && queue->count == 0 && queue->staging == 0);
    KvpNdisQueueDestroy(queue);
    /* A reset invalidates a producer already copying, without dropping later
     * frames from the next epoch or allowing the older producer to publish. */
    queue = KvpNdisQueueCreate(); assert(queue != NULL);
    gate_entered = gate_release = 0;
    assert(pthread_create(&staged, NULL, staged_producer, NULL) == 0);
    wait_staged(); KvpNdisQueueClear(queue);
    assert(KvpNdisQueuePushNetBuffer(queue, &second) == NDIS_STATUS_SUCCESS);
    resume_staged(); assert(pthread_join(staged, NULL) == 0);
    assert(gated_status == NDIS_STATUS_PAUSED && queue->count == 1 && queue->staging == 0);
    assert(KvpNdisQueuePop(queue, frame, sizeof(frame), &length) == NDIS_STATUS_SUCCESS);
    assert(KvpNdisQueuePop(queue, frame, sizeof(frame), &length) == NDIS_STATUS_FAILURE);
    /* Generation must never wrap and make a stale producer valid again. */
    queue->epoch = ~(ULONG64)0;
    KvpNdisQueueClear(queue);
    assert(KvpNdisQueuePushNetBuffer(queue, &second) == NDIS_STATUS_PAUSED);
    KvpNdisQueueDestroy(queue);
    /* Competing inserts fill space after preliminary check, before commit. */
    queue = KvpNdisQueueCreate(); assert(queue != NULL);
    gate_entered = gate_release = 0;
    assert(pthread_create(&staged, NULL, staged_producer, NULL) == 0);
    wait_staged();
    for (slot = 0; slot < KVP_NDIS_QUEUE_CAPACITY - 1; ++slot)
        assert(KvpNdisQueuePushNetBuffer(queue, &second) == NDIS_STATUS_SUCCESS);
    resume_staged(); assert(pthread_join(staged, NULL) == 0);
    assert(gated_status == NDIS_STATUS_RESOURCES && queue->count == KVP_NDIS_QUEUE_CAPACITY - 1 && queue->staging == 0);
    KvpNdisQueueDestroy(queue);
    puts("LAB_ONLY: fermeture concurrente de la file testee");
    return 0;
}
