/* LAB_ONLY: fake NDIS, fake IPC and deterministic queue-clear hook.
 * No real service, NDIS adapter or production authorization is involved. */
#include "kvp_data_gate_lab.h"
#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
static KVP_DATA_GATE_LAB old_gate;
static pthread_mutex_t lock=PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cond=PTHREAD_COND_INITIALIZER;
static int clear_entered, resume_clear, clears;
static NDIS_STATUS first_status;
int KeGetCurrentIrql(void) { return 0; }
NDIS_STATUS KvpRxIndicateCopy(NDIS_HANDLE a, NDIS_HANDLE b, const UCHAR *c, ULONG d)
{ (void)a; (void)b; (void)c; (void)d; assert(!"unexpected RX indication"); return NDIS_STATUS_FAILURE; }
/* Only the gate translation unit calls this hook; the queue is unmodified. */
VOID KvpTestQueueClear(KVP_NDIS_QUEUE *queue)
{
    assert(pthread_mutex_lock(&lock)==0); ++clears; clear_entered=1;
    assert(pthread_cond_broadcast(&cond)==0);
    while(!resume_clear) assert(pthread_cond_wait(&cond,&lock)==0);
    assert(pthread_mutex_unlock(&lock)==0);
    KvpNdisQueueClear(queue);
}
static void *first_close(void *unused)
{ (void)unused; first_status=KvpDataGateClose(&old_gate); return NULL; }
int main(void)
{
    KVP_ADAPTER_RESOURCES resources; KVP_DATA_GATE_LAB next_gate;
    KvpIpcBindingLab binding={{1},{2},3}; UCHAR mac[6]={2,0,0,0,0,1};
    UCHAR old_frame[60]={0x11}, new_frame[60]={0x22}, output[1518], request[56]={0};
    NET_BUFFER old_buffer={60,old_frame,NULL}, new_buffer={60,new_frame,NULL};
    ULONG length; pthread_t close_thread; int adapter,pool;
    memset(&resources,0,sizeof(resources)); resources.tx=KvpNdisQueueCreate(); assert(resources.tx);
    resources.rx_nbl_pool=&pool;
    assert(KvpDataGateInitialize(&old_gate,123,&binding,&resources,&adapter,mac)==NDIS_STATUS_SUCCESS);
    assert(KvpNdisQueuePushNetBuffer(resources.tx,&old_buffer)==NDIS_STATUS_SUCCESS);
    assert(pthread_create(&close_thread,NULL,first_close,NULL)==0);
    assert(pthread_mutex_lock(&lock)==0);
    while(!clear_entered) assert(pthread_cond_wait(&cond,&lock)==0);
    assert(pthread_mutex_unlock(&lock)==0);
    /* Do not acknowledge a concurrent close while the purge is unfinished. */
    assert(KvpDataGateClose(&old_gate)==NDIS_STATUS_NOT_ACCEPTED);
    assert(pthread_mutex_lock(&lock)==0); assert(clears==1); resume_clear=1;
    assert(pthread_cond_broadcast(&cond)==0); assert(pthread_mutex_unlock(&lock)==0);
    assert(pthread_join(close_thread,NULL)==0 && first_status==NDIS_STATUS_SUCCESS);
    assert(resources.tx->count==0);
    /* Reopening is externally serialized after first close and rundown. */
    binding.generation=4;
    assert(KvpDataGateInitialize(&next_gate,123,&binding,&resources,&adapter,mac)==NDIS_STATUS_SUCCESS);
    next_gate.authorized=1; /* test injection, no production activation API */
    assert(KvpNdisQueuePushNetBuffer(resources.tx,&new_buffer)==NDIS_STATUS_SUCCESS);
    assert(KvpDataGateClose(&old_gate)==NDIS_STATUS_SUCCESS);
    assert(clears==1 && resources.tx->count==1);
    memcpy(request,"KVK1",4); request[4]=1; request[5]=KVP_IPC_TX_PULL;
    request[8]=1; request[24]=2; request[40]=4;
    assert(KvpDataGateRequestForOperation(&next_gate,123,KVP_IPC_TX_PULL,request,sizeof(request),
                                          output,sizeof(output),&length)==NDIS_STATUS_SUCCESS);
    assert(length==60 && memcmp(output,new_frame,60)==0);
    assert(KvpDataGateClose(&next_gate)==NDIS_STATUS_SUCCESS);
    KvpDataGateDestroy(&next_gate); KvpDataGateDestroy(&old_gate); KvpNdisQueueDestroy(resources.tx);
    puts("LAB_ONLY: fermeture concurrente et rejeu ancien ne purgent pas la nouvelle session"); return 0;
}
