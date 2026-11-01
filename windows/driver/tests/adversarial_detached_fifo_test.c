/* LAB_ONLY: detached queue with pthread/NDIS doubles, no real RX indication. */
#include "ndis_rx_detached_lab.h"
#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#define ROUNDS 100
static KVP_RX_DETACHED_QUEUE queue;
static KVP_RX_DETACHED_TICKET ticket;
static pthread_barrier_t start;
static NDIS_STATUS commit_status;
static ULONG stop_active;
static void *commit_worker(void *unused)
{ (void)unused; pthread_barrier_wait(&start); commit_status=KvpRxDetachedCommit(&queue,&ticket); return NULL; }
static void *stop_worker(void *unused)
{ (void)unused; pthread_barrier_wait(&start); stop_active=KvpRxDetachedStop(&queue); return NULL; }
static KVP_RX_DETACHED_TICKET stage(UCHAR marker)
{
    UCHAR frame[60]; KVP_RX_DETACHED_TICKET result;
    memset(frame,marker,sizeof(frame));
    assert(KvpRxDetachedStage(&queue,frame,sizeof(frame),&result)==NDIS_STATUS_SUCCESS);
    return result;
}
static void expect(UCHAR marker)
{
    UCHAR output[60]; ULONG length; KVP_RX_DETACHED_TICKET active;
    assert(KvpRxDetachedTake(&queue,output,sizeof(output),&length,&active)==NDIS_STATUS_SUCCESS);
    assert(length==sizeof(output) && output[0]==marker && output[59]==marker);
    assert(KvpRxDetachedRelease(&queue,&active)==NDIS_STATUS_SUCCESS);
}
int main(void)
{
    KVP_RX_DETACHED_TICKET a,b,c,active; UCHAR output[60]; ULONG length;
    pthread_t commit,stop; int i;
    KvpRxDetachedInitialize(&queue); assert(KvpRxDetachedOpen(&queue)==NDIS_STATUS_SUCCESS);
    a=stage(0xa1); b=stage(0xb2);
    assert(KvpRxDetachedCommit(&queue,&a)==NDIS_STATUS_SUCCESS);
    assert(KvpRxDetachedCommit(&queue,&b)==NDIS_STATUS_SUCCESS);
    expect(0xa1); c=stage(0xc3);
    assert(c.slot==a.slot); /* exercise low-index reuse while B is READY */
    assert(KvpRxDetachedCommit(&queue,&c)==NDIS_STATUS_SUCCESS);
    expect(0xb2); expect(0xc3);
    /* Visibility follows commit order, even when staging order differs. */
    a=stage(0xa1); b=stage(0xb2);
    assert(KvpRxDetachedCommit(&queue,&b)==NDIS_STATUS_SUCCESS);
    assert(KvpRxDetachedCommit(&queue,&a)==NDIS_STATUS_SUCCESS);
    expect(0xb2); expect(0xa1);
    assert(KvpRxDetachedStop(&queue)==0);
    for(i=0;i<ROUNDS;++i) {
        assert(KvpRxDetachedOpen(&queue)==NDIS_STATUS_SUCCESS);
        ticket=stage(0x42); assert(pthread_barrier_init(&start,NULL,3)==0);
        assert(pthread_create(&commit,NULL,commit_worker,NULL)==0);
        assert(pthread_create(&stop,NULL,stop_worker,NULL)==0);
        pthread_barrier_wait(&start);
        assert(pthread_join(commit,NULL)==0 && pthread_join(stop,NULL)==0);
        assert(commit_status==NDIS_STATUS_SUCCESS || commit_status==NDIS_STATUS_NOT_ACCEPTED);
        assert(stop_active==0 && pthread_barrier_destroy(&start)==0);
        assert(KvpRxDetachedOpen(&queue)==NDIS_STATUS_SUCCESS);
        assert(KvpRxDetachedCommit(&queue,&ticket)==NDIS_STATUS_NOT_ACCEPTED);
        assert(KvpRxDetachedTake(&queue,output,sizeof(output),&length,&active)==NDIS_STATUS_NOT_ACCEPTED);
        assert(KvpRxDetachedStop(&queue)==0);
    }
    KvpRxDetachedDestroy(&queue);
    puts("LAB_ONLY: FIFO de commit et 100 courses Commit/Stop avec doublures"); return 0;
}
