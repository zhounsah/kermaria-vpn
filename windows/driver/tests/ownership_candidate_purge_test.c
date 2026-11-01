/* LAB_ONLY: actual extracted purge helper and queue/registry with doubles. */
#include "ndis_data_candidate_lab.h"
#include "kvp_session_state_lab.h"
#include <assert.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
typedef struct _KVP_ADAPTER_CONTEXT {
    KVP_ADAPTER_RESOURCES resources;
    UCHAR current_mac[6], instance_id[16];
    KVP_INSTANCE_ENTRY_LAB instance_entry;
} KVP_ADAPTER_CONTEXT;
static KVP_ADAPTER_CONTEXT adapter;
static KVP_INSTANCE_REGISTRY_LAB registry;
static pthread_mutex_t lock=PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cond=PTHREAD_COND_INITIALIZER;
static int stage_entered, stage_release;
static atomic_int halted;
static PNET_BUFFER gated_buffer;
static NET_BUFFER_LIST *gated_list;
static NDIS_STATUS stage_result;
int KeGetCurrentIrql(void) { return 0; }
ULONG64 KeQueryInterruptTimePrecise(ULONG64 *qpc) { *qpc=1; return 1; }
void kvp_test_before_get_data(PNET_BUFFER buffer)
{
    if (buffer!=gated_buffer) return;
    pthread_mutex_lock(&lock); stage_entered=1; pthread_cond_broadcast(&cond);
    while (!stage_release) pthread_cond_wait(&cond,&lock);
    pthread_mutex_unlock(&lock);
}
#include "ownership_candidate_purge_extracted.inc"
static void *staged(void *unused)
{
    (void)unused; stage_result=KvpNdisQueuePushNbl(adapter.resources.tx,gated_list); return NULL;
}
static void *halt_adapter(void *unused)
{
    (void)unused;
    /* Match candidate Halt ordering: close queue before withdrawing entry. */
    KvpNdisQueueClose(adapter.resources.tx);
    assert(KvpInstanceWithdrawAndDrain(&registry,&adapter.instance_entry)==NDIS_STATUS_SUCCESS);
    atomic_store(&halted,1); return NULL;
}
int main(void)
{
    KVP_INSTANCE_ENTRY_LAB bad={0}, *reference;
    KVP_ADAPTER_CONTEXT replacement={0};
    UCHAR id[16]={1}, mac[6]={2,0,0,0,0,1}, frame[60]={0}, result[60];
    NET_BUFFER buffer={.length=60,.data=frame,.next=NULL};
    NET_BUFFER_LIST nbl={.first=&buffer,.next=NULL,.status=0};
    ULONG length; ULONG64 old_generation; int owner, other; pthread_t producer, halt;
    assert(KvpAdapterCandidatePurge(NULL)==NDIS_STATUS_INVALID_DATA);
    assert(KvpInstanceRegistryInitialize(&registry,1)==NDIS_STATUS_SUCCESS);
    KvpInstanceEntryInitialize(&adapter.instance_entry);
    memcpy(adapter.instance_id,id,16); memcpy(adapter.current_mac,mac,6);
    adapter.resources.tx=KvpNdisQueueCreate(); assert(adapter.resources.tx);
    adapter.resources.initialized=1;
    assert(KvpInstancePublishWithIdentity(&registry,&adapter.instance_entry,42,&adapter,id,mac)==NDIS_STATUS_SUCCESS);
    assert(KvpDataCandidateResumeByInstance(&adapter.instance_entry)==NDIS_STATUS_SUCCESS);
    assert(KvpInstanceClaim(&registry,42,adapter.instance_entry.generation,&owner)==NDIS_STATUS_SUCCESS);
    reference=KvpInstanceAcquireClaim(&registry,42,adapter.instance_entry.generation,&owner); assert(reference);
    old_generation=reference->generation;
    adapter.resources.initialized=0;
    assert(KvpAdapterCandidatePurge(reference)==NDIS_STATUS_NOT_ACCEPTED);
    adapter.resources.initialized=1;
    {
        KVP_NDIS_QUEUE *saved=adapter.resources.tx;
        adapter.resources.tx=NULL;
        assert(KvpAdapterCandidatePurge(reference)==NDIS_STATUS_NOT_ACCEPTED);
        adapter.resources.tx=saved;
    }
    bad.adapter=&adapter; bad.luid=42; bad.generation=reference->generation; bad.has_identity=1;
    assert(KvpAdapterCandidatePurge(&bad)==NDIS_STATUS_NOT_ACCEPTED);
    adapter.current_mac[5]^=1;
    assert(KvpAdapterCandidatePurge(reference)==NDIS_STATUS_NOT_ACCEPTED);
    adapter.current_mac[5]^=1;
    adapter.instance_id[0]^=1;
    assert(KvpAdapterCandidatePurge(reference)==NDIS_STATUS_NOT_ACCEPTED);
    adapter.instance_id[0]^=1;
    assert(KvpNdisQueuePushNetBuffer(adapter.resources.tx,&buffer)==NDIS_STATUS_SUCCESS);
    assert(KvpAdapterCandidatePurge(reference)==NDIS_STATUS_SUCCESS);
    assert(KvpNdisQueuePop(adapter.resources.tx,result,sizeof(result),&length)==NDIS_STATUS_FAILURE && !length);
    assert(KvpInstanceClaim(&registry,42,reference->generation,&other)==NDIS_STATUS_NOT_ACCEPTED);
    /* Defence in depth: purge invalidates an old staged producer. Normal
     * integration must still stop and drain producers before the purge. */
    gated_buffer=&buffer; gated_list=&nbl;
    assert(pthread_create(&producer,NULL,staged,NULL)==0);
    pthread_mutex_lock(&lock); while(!stage_entered) pthread_cond_wait(&cond,&lock); pthread_mutex_unlock(&lock);
    assert(KvpAdapterCandidatePurge(reference)==NDIS_STATUS_SUCCESS);
    pthread_mutex_lock(&lock); stage_release=1; pthread_cond_broadcast(&cond); pthread_mutex_unlock(&lock);
    assert(pthread_join(producer,NULL)==0 && stage_result==NDIS_STATUS_PAUSED && !adapter.resources.tx->count);
    assert(pthread_create(&halt,NULL,halt_adapter,NULL)==0);
    for (;;) {
        int closed; NdisAcquireSpinLock(&adapter.resources.tx->lock);
        closed=adapter.resources.tx->closed; NdisReleaseSpinLock(&adapter.resources.tx->lock);
        if (closed) break;
        sched_yield();
    }
    assert(!atomic_load(&halted));
    assert(KvpAdapterCandidatePurge(reference)==NDIS_STATUS_SUCCESS);
    assert(KvpNdisQueuePushNetBuffer(adapter.resources.tx,&buffer)==NDIS_STATUS_PAUSED);
    KvpInstanceRelease(reference);
    assert(pthread_join(halt,NULL)==0 && atomic_load(&halted));
    /* A replacement allocates a fresh queue and receives a new generation;
     * keep the closed old queue alive here to test their independence. */
    KvpInstanceEntryInitialize(&replacement.instance_entry);
    memcpy(replacement.instance_id,id,16); memcpy(replacement.current_mac,mac,6);
    replacement.resources.tx=KvpNdisQueueCreate(); assert(replacement.resources.tx);
    replacement.resources.initialized=1;
    assert(replacement.resources.tx!=adapter.resources.tx);
    assert(KvpInstancePublishWithIdentity(&registry,&replacement.instance_entry,42,&replacement,id,mac)==NDIS_STATUS_SUCCESS);
    assert(replacement.instance_entry.generation!=old_generation);
    frame[0]=0x42;
    assert(KvpNdisQueuePushNetBuffer(replacement.resources.tx,&buffer)==NDIS_STATUS_SUCCESS);
    assert(KvpNdisQueuePop(adapter.resources.tx,result,sizeof(result),&length)==NDIS_STATUS_PAUSED);
    assert(KvpNdisQueuePop(replacement.resources.tx,result,sizeof(result),&length)==NDIS_STATUS_SUCCESS && result[0]==0x42);
    assert(KvpInstanceWithdrawAndDrain(&registry,&replacement.instance_entry)==NDIS_STATUS_SUCCESS);
    KvpNdisQueueDestroy(replacement.resources.tx);
    KvpNdisQueueDestroy(adapter.resources.tx); KvpInstanceRegistryDestroy(&registry);
    puts("LAB_ONLY: owner purge, stale staging, PnP withdrawal and independent replacement queue"); return 0;
}
