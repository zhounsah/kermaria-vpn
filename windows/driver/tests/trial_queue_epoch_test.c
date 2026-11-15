#include "ndis_queue_lab.h"
#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cond = PTHREAD_COND_INITIALIZER;
static int entered, release_copy;
static PNET_BUFFER blocked;
static atomic_int block_enabled;
static KVP_NDIS_QUEUE *queue;
static NET_BUFFER_LIST list;
static KVP_LINK_TUPLE_TRIAL_LAB old_tuple;
static NDIS_STATUS producer_status;

void kvp_test_before_get_data(PNET_BUFFER buffer)
{
    if (buffer != blocked || !atomic_load(&block_enabled)) return;
    pthread_mutex_lock(&lock);
    entered = 1;
    pthread_cond_broadcast(&cond);
    while (!release_copy) pthread_cond_wait(&cond, &lock);
    pthread_mutex_unlock(&lock);
}
static void *producer(void *unused)
{
    (void)unused;
    producer_status = KvpNdisQueuePushNblTrial(queue, &list, &old_tuple, 7);
    return NULL;
}
int main(void)
{
    UCHAR bytes[60] = {0x42}, output[60];
    NET_BUFFER buffer = {sizeof(bytes), bytes, NULL};
    KVP_LINK_TUPLE_TRIAL_LAB current;
    ULONG length;
    pthread_t thread;
    memset(&old_tuple, 0, sizeof(old_tuple));
    old_tuple.availability_epoch = 1;
    old_tuple.deadline = 100;
    current = old_tuple;
    current.availability_epoch = 2;
    list.first = &buffer; list.next = NULL; list.status = 0;
    queue = KvpNdisQueueCreate(); assert(queue);
    /* An in-flight consumer can straddle KVR1 in either direction. */
    { KVP_LINK_TUPLE_TRIAL_LAB extended=old_tuple; extended.deadline=200;
      assert(KvpNdisQueuePushNblTrial(queue,&list,&old_tuple,7)==NDIS_STATUS_SUCCESS);
      assert(KvpNdisQueueTryPopTrial(queue,output,sizeof(output),&length,&extended,7)==KVP_QUEUE_POP_FRAME);
      assert(KvpNdisQueuePushNblTrial(queue,&list,&extended,7)==NDIS_STATUS_SUCCESS);
      assert(KvpNdisQueueTryPopTrial(queue,output,sizeof(output),&length,&old_tuple,7)==KVP_QUEUE_POP_FRAME);
    }
    /* A short read of the current effect must preserve the copy. */
    assert(KvpNdisQueuePushNblTrial(queue, &list, &current, 8) == NDIS_STATUS_SUCCESS);
    assert(KvpNdisQueueTryPopTrial(queue, output, 1, &length, &current, 8) == KVP_QUEUE_POP_SHORT);
    assert(length == 60 && queue->count == 1);
    assert(KvpNdisQueueTryPopTrial(queue, output, sizeof(output), &length, &current, 8) == KVP_QUEUE_POP_FRAME);
    assert(length == 60 && output[0] == 0x42 && queue->count == 0);
    /* An old queued head causes a purge, also invalidating an old copy
     * already staging. A new epoch may publish while that copy is blocked. */
    assert(KvpNdisQueuePushNblTrial(queue, &list, &old_tuple, 7) == NDIS_STATUS_SUCCESS);
    blocked = &buffer; atomic_store(&block_enabled, 1);
    assert(pthread_create(&thread, NULL, producer, NULL) == 0);
    pthread_mutex_lock(&lock);
    while (!entered) pthread_cond_wait(&cond, &lock);
    pthread_mutex_unlock(&lock);
    assert(KvpNdisQueueTryPopTrial(queue, output, sizeof(output), &length, &current, 8) == KVP_QUEUE_POP_INVALID);
    assert(length == 0 && queue->count == 0 && queue->staging == 1);
    atomic_store(&block_enabled, 0);
    assert(KvpNdisQueuePushNblTrial(queue, &list, &current, 8) == NDIS_STATUS_SUCCESS);
    pthread_mutex_lock(&lock); release_copy = 1; pthread_cond_broadcast(&cond); pthread_mutex_unlock(&lock);
    assert(pthread_join(thread, NULL) == 0);
    assert(producer_status == NDIS_STATUS_PAUSED && queue->staging == 0 && queue->count == 1);
    assert(KvpNdisQueueTryPopTrial(queue, output, sizeof(output), &length, &current, 8) == KVP_QUEUE_POP_FRAME);
    assert(length == 60 && output[0] == 0x42);
    assert(KvpNdisQueueTryPopTrial(queue, output, sizeof(output), &length, &current, 8) == KVP_QUEUE_POP_EMPTY);
    KvpNdisQueueDestroy(queue);
    puts("LAB_ONLY: stale trial TX head purges and invalidates in-flight staging");
    return 0;
}
