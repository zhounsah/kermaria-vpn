/* LAB_ONLY pthread model: no WDK ABI, worker or real NDIS callbacks. */
#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include "ndis_rx_detached_lab.h"
static KVP_RX_DETACHED_QUEUE queue;
static UCHAR frame[60];
static pthread_barrier_t barrier;
static void *stage_then_commit(void *unused)
{
    KVP_RX_DETACHED_TICKET ticket;
    (void)unused;
    assert(KvpRxDetachedStage(&queue,frame,sizeof(frame),&ticket)==NDIS_STATUS_SUCCESS);
    pthread_barrier_wait(&barrier);
    pthread_barrier_wait(&barrier);
    assert(KvpRxDetachedCommit(&queue,&ticket)==NDIS_STATUS_NOT_ACCEPTED);
    return NULL;
}
int main(void)
{
    KVP_RX_DETACHED_TICKET staged[8], active, stale;
    UCHAR output[1514]; ULONG length, i; pthread_t thread;
    memset(frame,0x5a,sizeof(frame)); KvpRxDetachedInitialize(&queue);
    assert(KvpRxDetachedOpen(&queue)==NDIS_STATUS_SUCCESS);
    for (i=0;i<8;++i) assert(KvpRxDetachedStage(&queue,frame,sizeof(frame),&staged[i])==NDIS_STATUS_SUCCESS);
    assert(KvpRxDetachedStage(&queue,frame,sizeof(frame),&stale)==NDIS_STATUS_RESOURCES);
    assert(KvpRxDetachedTake(&queue,output,sizeof(output),&length,&active)==NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpRxDetachedDiscard(&queue,&staged[7])==NDIS_STATUS_SUCCESS);
    assert(KvpRxDetachedCommit(&queue,&staged[7])==NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpRxDetachedStage(&queue,frame,sizeof(frame),&staged[7])==NDIS_STATUS_SUCCESS);
    assert(KvpRxDetachedCommit(&queue,&staged[0])==NDIS_STATUS_SUCCESS);
    assert(KvpRxDetachedCommit(&queue,&staged[0])==NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpRxDetachedTake(&queue,output,59,&length,&active)==NDIS_STATUS_BUFFER_TOO_SHORT && length==60);
    assert(KvpRxDetachedTake(&queue,output,sizeof(output),&length,&active)==NDIS_STATUS_SUCCESS);
    assert(length==60 && !memcmp(frame,output,60));
    assert(KvpRxDetachedDiscard(&queue,&active)==NDIS_STATUS_NOT_ACCEPTED);
    stale=active;
    assert(KvpRxDetachedStop(&queue)==1);
    assert(KvpRxDetachedOpen(&queue)==NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpRxDetachedCommit(&queue,&staged[1])==NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpRxDetachedRelease(&queue,&active)==NDIS_STATUS_SUCCESS);
    assert(KvpRxDetachedRelease(&queue,&active)==NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpRxDetachedOpen(&queue)==NDIS_STATUS_SUCCESS);
    assert(KvpRxDetachedStage(&queue,frame,sizeof(frame),&staged[0])==NDIS_STATUS_SUCCESS);
    assert(staged[0].serial!=stale.serial);
    assert(KvpRxDetachedRelease(&queue,&stale)==NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpRxDetachedStop(&queue)==0);
    assert(KvpRxDetachedOpen(&queue)==NDIS_STATUS_SUCCESS);
    assert(!pthread_barrier_init(&barrier,NULL,2));
    assert(!pthread_create(&thread,NULL,stage_then_commit,NULL));
    pthread_barrier_wait(&barrier);
    assert(KvpRxDetachedStop(&queue)==0);
    assert(KvpRxDetachedOpen(&queue)==NDIS_STATUS_SUCCESS);
    pthread_barrier_wait(&barrier);
    assert(!pthread_join(thread,NULL));
    assert(KvpRxDetachedTake(&queue,output,sizeof(output),&length,&active)==NDIS_STATUS_NOT_ACCEPTED);
    assert(!pthread_barrier_destroy(&barrier));
    /* Reusing the first slot must not overtake an earlier committed frame. */
    frame[0]=1;
    assert(KvpRxDetachedStage(&queue,frame,sizeof(frame),&staged[0])==NDIS_STATUS_SUCCESS);
    frame[0]=2;
    assert(KvpRxDetachedStage(&queue,frame,sizeof(frame),&staged[1])==NDIS_STATUS_SUCCESS);
    assert(KvpRxDetachedCommit(&queue,&staged[0])==NDIS_STATUS_SUCCESS);
    assert(KvpRxDetachedCommit(&queue,&staged[1])==NDIS_STATUS_SUCCESS);
    assert(KvpRxDetachedTake(&queue,output,sizeof(output),&length,&active)==NDIS_STATUS_SUCCESS && output[0]==1);
    assert(KvpRxDetachedRelease(&queue,&active)==NDIS_STATUS_SUCCESS);
    frame[0]=3;
    assert(KvpRxDetachedStage(&queue,frame,sizeof(frame),&staged[2])==NDIS_STATUS_SUCCESS);
    assert(KvpRxDetachedCommit(&queue,&staged[2])==NDIS_STATUS_SUCCESS);
    assert(KvpRxDetachedTake(&queue,output,sizeof(output),&length,&active)==NDIS_STATUS_SUCCESS && output[0]==2);
    assert(KvpRxDetachedRelease(&queue,&active)==NDIS_STATUS_SUCCESS);
    assert(KvpRxDetachedTake(&queue,output,sizeof(output),&length,&active)==NDIS_STATUS_SUCCESS && output[0]==3);
    assert(KvpRxDetachedRelease(&queue,&active)==NDIS_STATUS_SUCCESS);
    assert(KvpRxDetachedStop(&queue)==0);
    assert(KvpRxDetachedOpen(&queue)==NDIS_STATUS_SUCCESS);
    queue.next_serial = ~(ULONG64)0 - 1; /* no concurrent users in this fixture */
    assert(KvpRxDetachedStage(&queue,frame,sizeof(frame),&stale)==NDIS_STATUS_SUCCESS);
    assert(KvpRxDetachedCommit(&queue,&stale)==NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpRxDetachedStop(&queue)==0);
    assert(KvpRxDetachedOpen(&queue)==NDIS_STATUS_NOT_ACCEPTED);
    KvpRxDetachedDestroy(&queue);
    puts("LAB_ONLY: stage/stop/reopen, active drain and stale tickets tested with pthread stubs");
    return 0;
}
