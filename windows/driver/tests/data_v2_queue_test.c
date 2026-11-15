#include "ndis_queue_lab.h"
#include "kvp_data_v2_lab.h"
#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <stdatomic.h>
#include <sched.h>

typedef struct { atomic_int signaled, signals, resets, releases; } Event;
int kvp_test_alloc_fail_after = -1;
void KvpEventSignalLab(PVOID p) { Event *e=p; atomic_store(&e->signaled,1); atomic_fetch_add(&e->signals,1); }
void KvpEventResetLab(PVOID p) { Event *e=p; atomic_store(&e->signaled,0); atomic_fetch_add(&e->resets,1); }
void KvpEventReleaseLab(PVOID p) { Event *e=p; atomic_fetch_add(&e->releases,1); }
static KVP_NDIS_QUEUE *q;
static pthread_mutex_t gate_lock=PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t gate_cond=PTHREAD_COND_INITIALIZER;
static PNET_BUFFER gated;
static int gate_entered, gate_release;
void kvp_test_before_get_data(PNET_BUFFER b) {
    if (b != gated) return;
    pthread_mutex_lock(&gate_lock); gate_entered=1; pthread_cond_broadcast(&gate_cond);
    while (!gate_release) pthread_cond_wait(&gate_cond,&gate_lock);
    pthread_mutex_unlock(&gate_lock);
}

static KVP_LINK_TUPLE_TRIAL_LAB tuple;
static NET_BUFFER_LIST list;
static NDIS_STATUS staged_result;
static void *staged_push(void *p) { (void)p; staged_result=KvpNdisQueuePushNblTrial(q,&list,&tuple,9); return NULL; }
static atomic_int produced_done, received;
static void *wake_producer(void *arg) {
    int i; (void)arg;
    for (i=0;i<2000;i++) {
        NDIS_STATUS s;
        do { s=KvpNdisQueuePushNblTrial(q,&list,&tuple,9); if(s==NDIS_STATUS_RESOURCES) sched_yield(); } while(s==NDIS_STATUS_RESOURCES);
        assert(s==NDIS_STATUS_SUCCESS);
    }
    atomic_store(&produced_done,1); return NULL;
}
static void *wake_consumer(void *arg) {
    Event *e=arg; UCHAR output[64]; ULONG count, bytes; int loops=0;
    while (atomic_load(&received)<2000 && loops++<10000000) {
        if (atomic_load(&e->signaled)) {
            KVP_QUEUE_POP_RESULT_LAB r=KvpNdisQueueTryPopBatchTrial(q,output,sizeof(output),1,&count,&bytes,&tuple,9);
            assert(r==KVP_QUEUE_POP_FRAME || r==KVP_QUEUE_POP_EMPTY);
            if(r==KVP_QUEUE_POP_FRAME) atomic_fetch_add(&received,1);
        } else sched_yield();
    }
    return NULL;
}
static void *race_push(void *arg) {
    int i; (void)arg;
    for (i=0;i<10000;i++) { NDIS_STATUS s=KvpNdisQueuePushNblTrial(q,&list,&tuple,9); if(s==NDIS_STATUS_PAUSED) break; assert(s==NDIS_STATUS_SUCCESS || s==NDIS_STATUS_RESOURCES); }
    return NULL;
}
int main(void) {
    UCHAR frame[60]={0x44}, out[512];
    NET_BUFFER a={60,frame,NULL}, b={60,frame,NULL};
    ULONG n, bytes; ULONG64 stats[32]; Event e={0}, e2={0}; int owner=1, foreign=2; pthread_t thread;
    tuple.deadline=2; tuple.availability_epoch=1; list.first=&a; list.next=NULL; list.status=0;
    q=KvpNdisQueueCreate(); assert(q);
    assert(KvpNdisQueueSetNotification(q,&e,&owner,1));
    assert(!KvpNdisQueueSetNotification(q,&e2,&foreign,1));
    assert(KvpNdisQueuePushNblTrial(q,&list,&tuple,9)==NDIS_STATUS_SUCCESS);
    assert(atomic_load(&e.signaled));
    assert(KvpNdisQueueTryPopBatchTrial(q,out,63,2,&n,&bytes,&tuple,9)==KVP_QUEUE_POP_SHORT && !n && !bytes && q->count==1);
    assert(KvpNdisQueueTryPopBatchTrial(q,out,sizeof(out),2,&n,&bytes,&tuple,9)==KVP_QUEUE_POP_FRAME && n==1 && bytes==64 && out[0]==60 && out[1]==0 && out[4]==0x44);
    assert(!atomic_load(&e.signaled));
    assert(KvpNdisQueueSetNotification(q,&e2,&owner,2)); assert(atomic_load(&e.signaled) && atomic_load(&e.releases)==1);
    KvpNdisQueueClearNotification(q,&foreign); assert(!atomic_load(&e2.releases));
    a.next=&b; kvp_test_alloc_fail_after=0;
    assert(KvpNdisQueuePushNblTrial(q,&list,&tuple,9)==NDIS_STATUS_RESOURCES);
    kvp_test_alloc_fail_after=-1; q->staging=KVP_NDIS_MAX_STAGING;
    assert(KvpNdisQueuePushNblTrial(q,&list,&tuple,9)==NDIS_STATUS_RESOURCES); q->staging=0;
    assert(KvpNdisQueuePushNblTrial(q,&list,&tuple,9)==NDIS_STATUS_SUCCESS);
    { KVP_LINK_TUPLE_TRIAL_LAB other=tuple; other.availability_epoch++;
      q->slots[(q->head+1)%KVP_NDIS_QUEUE_CAPACITY].trial_tuple=other;
      memset(out,0xa5,sizeof(out));
      assert(KvpNdisQueueTryPopBatchTrial(q,out,sizeof(out),2,&n,&bytes,&tuple,9)==KVP_QUEUE_POP_INVALID && n==0 && out[0]==0xa5 && q->count==0);
      assert(KvpNdisQueuePushNblTrial(q,&list,&tuple,9)==NDIS_STATUS_SUCCESS); }
    assert(KvpNdisQueueTryPopBatchTrial(q,out,64,2,&n,&bytes,&tuple,9)==KVP_QUEUE_POP_FRAME && n==1 && q->count==1);
    { KVP_LINK_TUPLE_TRIAL_LAB other=tuple; other.availability_epoch++;
      assert(KvpNdisQueueTryPopBatchTrial(q,out,sizeof(out),2,&n,&bytes,&other,9)==KVP_QUEUE_POP_INVALID && q->count==0); }
    QueueStatsSnapshot(q,stats);
    assert(stats[KvpV2TxProduced]==5 && stats[KvpV2TxConsumed]==2 && stats[KvpV2TxAllocationFailures]==1 && stats[KvpV2TxStagingAllocations]==(KVP_DATA_V2_TX_FASTPATH ? 2u : 3u) && stats[KvpV2TxStagingBusy]==1 && stats[KvpV2TxHighWater]==2 && stats[KvpV2TxDepth]==0);
    /* Purge invalidates a chain copy staged outside the queue lock. */
    gated=&b; gate_entered=gate_release=0;
    assert(!pthread_create(&thread,NULL,staged_push,NULL));
    pthread_mutex_lock(&gate_lock);
    while (!gate_entered) pthread_cond_wait(&gate_cond,&gate_lock);
    pthread_mutex_unlock(&gate_lock);
    KvpNdisQueueClear(q); assert(atomic_load(&e2.signaled));
    pthread_mutex_lock(&gate_lock); gate_release=1; pthread_cond_broadcast(&gate_cond); pthread_mutex_unlock(&gate_lock);
    assert(!pthread_join(thread,NULL)); assert(staged_result==NDIS_STATUS_PAUSED && q->count==0);
    gated=NULL; a.next=NULL;
    assert(KvpNdisQueueTryPopBatchTrial(q,out,sizeof(out),2,&n,&bytes,&tuple,9)==KVP_QUEUE_POP_EMPTY);
    { pthread_t consumer;
      assert(!pthread_create(&consumer,NULL,wake_consumer,&e2));
      assert(!pthread_create(&thread,NULL,wake_producer,NULL));
      assert(!pthread_join(thread,NULL)); assert(!pthread_join(consumer,NULL));
      assert(atomic_load(&produced_done) && atomic_load(&received)==2000 && !atomic_load(&e2.signaled)); }
    assert(!pthread_create(&thread,NULL,race_push,NULL));
    for (int i=0;i<1000;i++) sched_yield(); KvpNdisQueueClose(q); assert(!pthread_join(thread,NULL));
    assert(atomic_load(&e2.signaled)); assert(KvpNdisQueueTryPopBatchTrial(q,out,sizeof(out),2,&n,&bytes,&tuple,9)==KVP_QUEUE_POP_CLOSED);
    KvpNdisQueueClearNotification(q,&owner); assert(atomic_load(&e2.releases)==1); KvpNdisQueueDestroy(q);
    puts("data_v2_queue: batch, identity, notification, staging and concurrent close PASS"); return 0;
}
