/* LAB_ONLY: reuse the fake IRP/control harness and replace the bridge by a
 * deliberately blocked stub. The real gate and NDIS are not exercised. */
#define main KvpEarlierDataPreflightMain
#include "adversarial_data_preflight_test.c"
#undef main
#include "kvp_data_bridge_contract_lab.h"
static int bridge_entered, release_bridge, cleanup_done, halt_done;
NDIS_STATUS KvpDataBridgeRequestLab(KVP_FILE_BINDING_LAB *bound,
    KVP_DATA_GATE_RESOLVER_LAB resolver,UCHAR operation,const UCHAR *input,
    ULONG input_length,UCHAR *output,ULONG output_capacity,ULONG *output_length,int *pause_ready)
{
    assert(bound && resolver && input && output && output_length && pause_ready);
    assert(operation==1 && input_length==56 && output_capacity==60 && resolver((PVOID)bound)==NULL);
    assert(pthread_mutex_lock(&lock)==0); bridge_entered=1; assert(pthread_cond_broadcast(&cond)==0);
    while(!release_bridge) assert(pthread_cond_wait(&cond,&lock)==0);
    assert(pthread_mutex_unlock(&lock)==0); *output_length=0; *pause_ready=0;
    return NDIS_STATUS_NOT_ACCEPTED;
}
static void *cleanup_thread(void *unused)
{
    (void)unused; assert(issue(&file,IRP_MJ_CLEANUP,0,NULL,0,0,1)==STATUS_SUCCESS);
    assert(pthread_mutex_lock(&lock)==0); cleanup_done=1;
    assert(pthread_cond_broadcast(&cond)==0); assert(pthread_mutex_unlock(&lock)==0); return NULL;
}
static void *halt_thread(void *unused)
{
    (void)unused; assert(KvpInstanceWithdrawAndDrain(&registry,&instance)==NDIS_STATUS_SUCCESS);
    assert(pthread_mutex_lock(&lock)==0); halt_done=1;
    assert(pthread_cond_broadcast(&cond)==0); assert(pthread_mutex_unlock(&lock)==0); return NULL;
}
int main(void)
{
    UCHAR id[16]={1},mac[6]={2,0,0,0,0,1},b[116]; int adapter; pthread_t data,revoke,cleanup,halt;
    TEST_FILE *context;
    assert(KvpInstanceRegistryInitialize(&registry,10)==NDIS_STATUS_SUCCESS);
    KvpInstanceEntryInitialize(&instance);
    assert(KvpInstancePublishWithIdentity(&registry,&instance,42,&adapter,id,mac)==NDIS_STATUS_SUCCESS);
    assert(KvpControlRegisterWithRegistryLab(&device,&control,&registry)==NDIS_STATUS_SUCCESS);
    assert(issue(&file,IRP_MJ_CREATE,0,NULL,0,0,1)==STATUS_SUCCESS);
    memset(b,0,sizeof(b)); memcpy(b,"KVB1",4); b[4]=1; write64(b+8,42); write64(b+16,instance.generation);
    assert(issue(&file,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_BIND_LAB,b,24,0,1)==STATUS_SUCCESS);
    memset(b,0,sizeof(b)); memcpy(b,"KVA1",4); b[4]=1; write64(b+8,42); write64(b+16,instance.generation);
    b[24]=1; b[40]=2; b[45]=1; b[48]=2; b[64]=3; write64(b+80,10000000);
    assert(issue(&file,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_ACTIVATE_LAB,b,88,16,1)==STATUS_SUCCESS);
    context=(TEST_FILE *)file.FsContext; assert(context);
    assert(pthread_create(&data,NULL,data_worker,NULL)==0);
    assert(pthread_mutex_lock(&lock)==0); while(!bridge_entered) assert(pthread_cond_wait(&cond,&lock)==0); assert(pthread_mutex_unlock(&lock)==0);
    assert(pthread_create(&revoke,NULL,revoke_worker,NULL)==0);
    for(;;) { int draining; NdisAcquireSpinLock(&context->session.lock); draining=context->session.drain_started; NdisReleaseSpinLock(&context->session.lock); if(draining) break; sched_yield(); }
    assert(pthread_create(&cleanup,NULL,cleanup_thread,NULL)==0);
    for(;;) { int stopped; NdisAcquireSpinLock(&context->binding.lock); stopped=context->binding.closed; NdisReleaseSpinLock(&context->binding.lock); if(stopped) break; sched_yield(); }
    assert(pthread_create(&halt,NULL,halt_thread,NULL)==0);
    for(;;) { int published; NdisAcquireSpinLock(&registry.lock); published=instance.published; NdisReleaseSpinLock(&registry.lock); if(!published) break; sched_yield(); }
    assert(pthread_mutex_lock(&lock)==0); assert(!revoke_done && !cleanup_done && !halt_done); release_bridge=1;
    assert(pthread_cond_broadcast(&cond)==0); assert(pthread_mutex_unlock(&lock)==0);
    assert(pthread_join(data,NULL)==0 && pthread_join(revoke,NULL)==0 && pthread_join(cleanup,NULL)==0 && pthread_join(halt,NULL)==0);
    assert(revoke_done && cleanup_done && halt_done);
    assert(issue(&file,IRP_MJ_CLOSE,0,NULL,0,0,1)==STATUS_SUCCESS);
    assert(atomic_load(&allocated)==atomic_load(&freed));
    KvpControlDeregisterLab(&control); KvpInstanceRegistryDestroy(&registry);
    puts("LAB_ONLY: pont fictif bloque retient reservation pendant REVOKE, CLEANUP et retrait simules"); return 0;
}
