/* LAB_ONLY: actual control/session code with fake IRPs, queue and NDIS.
 * A stale-frame result is an explicit test failure, not a live driver exploit. */
#include "kvp_control_device_lab.h"
#include "kvp_file_binding_lab.h"
#include "kvp_session_state_lab.h"
#include <assert.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef struct { EX_RUNDOWN_REF dispatches; KVP_FILE_BINDING_LAB binding; KVP_SESSION_STATE_LAB session; } TEST_FILE;
static KVP_CONTROL_DEVICE_LAB control;
static KVP_INSTANCE_REGISTRY_LAB registry;
static KVP_INSTANCE_ENTRY_LAB instance;
static DEVICE_OBJECT device;
static PDRIVER_DISPATCH *dispatch;
static FILE_OBJECT file_a,file_c;
static atomic_int queued,queue_closed,allocations,frees;
static atomic_int fail_purge_once;
static atomic_uint_fast64_t fake_ticks=100;
static pthread_mutex_t lock=PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cond=PTHREAD_COND_INITIALIZER;
static int purge_block,purge_entered,resume_purge,revoke_done,cleanup_done,halt_done;
int KeGetCurrentIrql(void) { return 0; }
ULONG64 KeQueryInterruptTimePrecise(ULONG64 *qpc) { *qpc=0; return atomic_load(&fake_ticks); }
struct _KVP_NDIS_QUEUE;
void KvpNdisQueueClear(struct _KVP_NDIS_QUEUE *q) { (void)q; atomic_store(&queued,0); }
/* Candidate-only stand-in: verifies a short instance reference is held and
 * simulates the adapter queue purge, but does not emulate an NDIS adapter. */
NDIS_STATUS KvpAdapterCandidatePurge(KVP_INSTANCE_ENTRY_LAB *entry)
{
    assert(entry==&instance);
    assert(pthread_mutex_lock(&entry->users.lock)==0); assert(entry->users.active>0);
    assert(pthread_mutex_unlock(&entry->users.lock)==0);
    if(atomic_exchange(&fail_purge_once,0)) return NDIS_STATUS_NOT_ACCEPTED;
    assert(pthread_mutex_lock(&lock)==0);
    if(purge_block) {
        purge_entered=1; assert(pthread_cond_broadcast(&cond)==0);
        while(!resume_purge) assert(pthread_cond_wait(&cond,&lock)==0);
    }
    assert(pthread_mutex_unlock(&lock)==0); atomic_store(&queued,0); return NDIS_STATUS_SUCCESS;
}
void *KvpTestAllocate(size_t n) { void *p=calloc(1,n); if(p) atomic_fetch_add(&allocations,1); return p; }
void KvpTestFree(void *p) { atomic_fetch_add(&frees,1); free(p); }
void KvpTestComplete(PIRP irp) { ++irp->complete; }
BOOLEAN KvpServiceIrpAllowedLab(PIRP irp) { return (BOOLEAN)(irp->RequestorMode==1); }
NDIS_STATUS NdisRegisterDeviceEx(NDIS_HANDLE h,NDIS_DEVICE_OBJECT_ATTRIBUTES *a,PDEVICE_OBJECT *o,NDIS_HANDLE *r)
{ assert(h && a); dispatch=a->MajorFunctions; *o=&device; *r=&device; return NDIS_STATUS_SUCCESS; }
VOID NdisDeregisterDeviceEx(NDIS_HANDLE h) { assert(h==&device); }
static void write64(UCHAR *p,ULONG64 n) { int i; for(i=0;i<8;++i) p[i]=(UCHAR)(n>>(8*i)); }
static int issue(FILE_OBJECT *f,int major,ULONG code,UCHAR *b,ULONG in,ULONG out)
{
    IRP irp={0}; int status; irp.stack.MajorFunction=(UCHAR)major; irp.stack.FileObject=f;
    irp.stack.Parameters.DeviceIoControl.IoControlCode=code;
    irp.stack.Parameters.DeviceIoControl.InputBufferLength=in; irp.stack.Parameters.DeviceIoControl.OutputBufferLength=out;
    irp.AssociatedIrp.SystemBuffer=b; irp.RequestorMode=1;
    status=dispatch[major](&device,&irp); assert(irp.complete==1 && irp.IoStatus.Status==status); return status;
}
static void start(FILE_OBJECT *file,UCHAR nonce)
{
    UCHAR b[88]={0}; assert(issue(file,IRP_MJ_CREATE,0,NULL,0,0)==STATUS_SUCCESS);
    memcpy(b,"KVB1",4); b[4]=1; write64(b+8,42); write64(b+16,instance.generation);
    assert(issue(file,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_BIND_LAB,b,24,0)==STATUS_SUCCESS);
    memset(b,0,sizeof(b)); memcpy(b,"KVA1",4); b[4]=1; write64(b+8,42); write64(b+16,instance.generation);
    b[24]=1; b[40]=2; b[45]=1; b[48]=2; b[64]=nonce; write64(b+80,10000000);
    assert(issue(file,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_ACTIVATE_LAB,b,88,16)==STATUS_SUCCESS);
    /* Publication is injected only by this model; production resolver remains closed. */
    assert(KvpDataCandidatePublish(&((TEST_FILE *)file->FsContext)->session)==NDIS_STATUS_SUCCESS);
}
static void *revoke_worker(void *unused)
{
    UCHAR b[24]={0}; (void)unused; memcpy(b,"KVX1",4); b[4]=1; b[8]=3;
    assert(issue(&file_a,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_REVOKE_LAB,b,24,0)==STATUS_SUCCESS);
    assert(pthread_mutex_lock(&lock)==0); revoke_done=1; assert(pthread_cond_broadcast(&cond)==0); assert(pthread_mutex_unlock(&lock)==0); return NULL;
}
static void *cleanup_worker(void *p)
{
    FILE_OBJECT *file=p; assert(issue(file,IRP_MJ_CLEANUP,0,NULL,0,0)==STATUS_SUCCESS);
    assert(pthread_mutex_lock(&lock)==0); cleanup_done=1; assert(pthread_cond_broadcast(&cond)==0); assert(pthread_mutex_unlock(&lock)==0); return NULL;
}
static void *halt_worker(void *unused)
{
    (void)unused; atomic_store(&queue_closed,1); atomic_store(&queued,0);
    assert(KvpInstanceWithdrawAndDrain(&registry,&instance)==NDIS_STATUS_SUCCESS);
    assert(pthread_mutex_lock(&lock)==0); halt_done=1; assert(pthread_cond_broadcast(&cond)==0); assert(pthread_mutex_unlock(&lock)==0); return NULL;
}
int main(void)
{
    UCHAR id[16]={1},mac[6]={2,0,0,0,0,1}; FILE_OBJECT file_b={0},competing={0},hold={0},probe={0},after_hold={0},expired={0},failed={0},failed_probe={0},recovered={0};
    KVP_SESSION_RESERVATION_LAB held; TEST_FILE *context; pthread_t revoke,cleanup,halt; int adapter,stale;
    assert(KvpInstanceRegistryInitialize(&registry,10)==NDIS_STATUS_SUCCESS);
    KvpInstanceEntryInitialize(&instance);
    assert(KvpInstancePublishWithIdentity(&registry,&instance,42,&adapter,id,mac)==NDIS_STATUS_SUCCESS);
    assert(KvpDataCandidateResumeByInstance(&instance)==NDIS_STATUS_SUCCESS);
    assert(KvpControlRegisterWithRegistryLab(&device,&control,&registry)==NDIS_STATUS_SUCCESS);
    start(&file_a,3); context=(TEST_FILE *)file_a.FsContext;
    assert(KvpDataCandidateTxAcquire(&instance,&held)); atomic_store(&queued,1);
    assert(pthread_create(&revoke,NULL,revoke_worker,NULL)==0);
    for(;;) { int draining; NdisAcquireSpinLock(&context->session.lock); draining=context->session.drain_started; NdisReleaseSpinLock(&context->session.lock); if(draining) break; sched_yield(); }
    assert(pthread_create(&cleanup,NULL,cleanup_worker,&file_a)==0);
    for(;;) { int stopped; NdisAcquireSpinLock(&context->binding.lock); stopped=context->binding.closed; NdisReleaseSpinLock(&context->binding.lock); if(stopped) break; sched_yield(); }
    assert(pthread_mutex_lock(&lock)==0); assert(!revoke_done && !cleanup_done); assert(pthread_mutex_unlock(&lock)==0);
    KvpDataCandidateTxRelease(&held);
    assert(pthread_join(revoke,NULL)==0 && pthread_join(cleanup,NULL)==0);
    assert(issue(&file_a,IRP_MJ_CLOSE,0,NULL,0,0)==STATUS_SUCCESS);
    start(&file_b,4); stale=atomic_exchange(&queued,0);
    assert(issue(&file_b,IRP_MJ_CLEANUP,0,NULL,0,0)==STATUS_SUCCESS);
    assert(issue(&file_b,IRP_MJ_CLOSE,0,NULL,0,0)==STATUS_SUCCESS);
    if(stale) {
        assert(KvpInstanceWithdrawAndDrain(&registry,&instance)==NDIS_STATUS_SUCCESS);
        KvpControlDeregisterLab(&control); KvpInstanceRegistryDestroy(&registry);
        puts("LAB_ONLY: ECHEC isolation, trame A visible par B dans la file fictive"); return 2;
    }
    /* A successful KVX1 purges but does not give away the claim while its
     * original file is still open. A fresh file can bind only after CLOSE. */
    start(&hold,6); atomic_store(&queued,1);
    {
        UCHAR rev[24]={0},bind[24]={0}; memcpy(rev,"KVX1",4); rev[4]=1; rev[8]=6;
        assert(issue(&hold,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_REVOKE_LAB,rev,24,0)==STATUS_SUCCESS);
        assert(!atomic_load(&queued));
        assert(issue(&probe,IRP_MJ_CREATE,0,NULL,0,0)==STATUS_SUCCESS);
        memcpy(bind,"KVB1",4); bind[4]=1; write64(bind+8,42); write64(bind+16,instance.generation);
        assert(issue(&probe,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_BIND_LAB,bind,24,0)==STATUS_ACCESS_DENIED);
        assert(issue(&probe,IRP_MJ_CLEANUP,0,NULL,0,0)==STATUS_SUCCESS && issue(&probe,IRP_MJ_CLOSE,0,NULL,0,0)==STATUS_SUCCESS);
        assert(issue(&hold,IRP_MJ_CLEANUP,0,NULL,0,0)==STATUS_SUCCESS && issue(&hold,IRP_MJ_CLOSE,0,NULL,0,0)==STATUS_SUCCESS);
        start(&after_hold,7); assert(!atomic_exchange(&queued,0));
        assert(issue(&after_hold,IRP_MJ_CLEANUP,0,NULL,0,0)==STATUS_SUCCESS && issue(&after_hold,IRP_MJ_CLOSE,0,NULL,0,0)==STATUS_SUCCESS);
    }
    /* Expired KVX1 is refused, but CLEANUP still drains and purges. */
    start(&expired,8); atomic_store(&queued,1); atomic_store(&fake_ticks,10000100);
    {
        UCHAR rev[24]={0}; memcpy(rev,"KVX1",4); rev[4]=1; rev[8]=8;
        assert(issue(&expired,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_REVOKE_LAB,rev,24,0)==STATUS_ACCESS_DENIED);
        assert(atomic_load(&queued));
        assert(issue(&expired,IRP_MJ_CLEANUP,0,NULL,0,0)==STATUS_SUCCESS && issue(&expired,IRP_MJ_CLOSE,0,NULL,0,0)==STATUS_SUCCESS);
        assert(!atomic_load(&queued));
    }
    atomic_store(&fake_ticks,100);
    /* A purge failure must not transfer the claim. CLOSE may retry, purge and
     * release it only after the failure has been removed. */
    start(&failed,9); atomic_store(&queued,1); atomic_store(&fail_purge_once,1);
    assert(issue(&failed,IRP_MJ_CLEANUP,0,NULL,0,0)==STATUS_SUCCESS && atomic_load(&queued));
    {
        UCHAR bind[24]={0}; assert(issue(&failed_probe,IRP_MJ_CREATE,0,NULL,0,0)==STATUS_SUCCESS);
        memcpy(bind,"KVB1",4); bind[4]=1; write64(bind+8,42); write64(bind+16,instance.generation);
        assert(issue(&failed_probe,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_BIND_LAB,bind,24,0)==STATUS_ACCESS_DENIED);
        assert(issue(&failed_probe,IRP_MJ_CLEANUP,0,NULL,0,0)==STATUS_SUCCESS && issue(&failed_probe,IRP_MJ_CLOSE,0,NULL,0,0)==STATUS_SUCCESS);
    }
    assert(issue(&failed,IRP_MJ_CLOSE,0,NULL,0,0)==STATUS_SUCCESS && !atomic_load(&queued));
    start(&recovered,10);
    assert(issue(&recovered,IRP_MJ_CLEANUP,0,NULL,0,0)==STATUS_SUCCESS && issue(&recovered,IRP_MJ_CLOSE,0,NULL,0,0)==STATUS_SUCCESS);
    /* HOLD purge while Halt closes the fake queue and withdraws the instance.
     * Halt must wait for the short reference held by the cleanup path. */
    start(&file_c,5); atomic_store(&queued,1); purge_block=1; cleanup_done=0;
    assert(pthread_create(&cleanup,NULL,cleanup_worker,&file_c)==0);
    assert(pthread_mutex_lock(&lock)==0); while(!purge_entered) assert(pthread_cond_wait(&cond,&lock)==0); assert(pthread_mutex_unlock(&lock)==0);
    /* Exclusive claim cannot move to another file while purge is pending. */
    {
        UCHAR b[24]={0};
        assert(issue(&competing,IRP_MJ_CREATE,0,NULL,0,0)==STATUS_SUCCESS);
        memcpy(b,"KVB1",4); b[4]=1; write64(b+8,42); write64(b+16,instance.generation);
        assert(issue(&competing,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_BIND_LAB,b,24,0)==STATUS_ACCESS_DENIED);
        assert(issue(&competing,IRP_MJ_CLEANUP,0,NULL,0,0)==STATUS_SUCCESS);
        assert(issue(&competing,IRP_MJ_CLOSE,0,NULL,0,0)==STATUS_SUCCESS);
    }
    assert(pthread_create(&halt,NULL,halt_worker,NULL)==0);
    for(;;) { int published; NdisAcquireSpinLock(&registry.lock); published=instance.published; NdisReleaseSpinLock(&registry.lock); if(!published) break; sched_yield(); }
    assert(pthread_mutex_lock(&lock)==0); assert(!halt_done && !cleanup_done); resume_purge=1;
    assert(pthread_cond_broadcast(&cond)==0); assert(pthread_mutex_unlock(&lock)==0);
    assert(pthread_join(cleanup,NULL)==0 && pthread_join(halt,NULL)==0);
    assert(atomic_load(&queue_closed) && !atomic_load(&queued));
    assert(issue(&file_c,IRP_MJ_CLOSE,0,NULL,0,0)==STATUS_SUCCESS);
    assert(atomic_load(&allocations)==atomic_load(&frees));
    KvpControlDeregisterLab(&control); KvpInstanceRegistryDestroy(&registry);
    puts("LAB_ONLY: purge A avant B et retrait concurrent verifies sur queue fictive"); return 0;
}
