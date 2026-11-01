/* LAB_ONLY: actual candidate control dispatch with pthread/NDIS doubles.
 * No driver, VM, NDIS callback or real receive indication is used. */
#include "kvp_control_device_lab.h"
#include "kvp_session_state_lab.h"
#include <assert.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct { EX_RUNDOWN_REF dispatches; KVP_FILE_BINDING_LAB binding; KVP_SESSION_STATE_LAB session; } TEST_FILE_PREFIX;
static KVP_CONTROL_DEVICE_LAB control;
static KVP_INSTANCE_REGISTRY_LAB registry;
static KVP_INSTANCE_ENTRY_LAB entry;
static DEVICE_OBJECT device;
static PDRIVER_DISPATCH *dispatch;
static FILE_OBJECT file;
static pthread_mutex_t lock=PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cv=PTHREAD_COND_INITIALIZER;
static int block_alloc, allocated, resume_alloc;
static atomic_int alloc_count, free_count, activation_done, cleanup_done;
static atomic_uint_fast64_t ticks=100;
static int activation_status;
static UCHAR activation[88];
int KeGetCurrentIrql(void) { return PASSIVE_LEVEL; }
ULONG64 KeQueryInterruptTimePrecise(ULONG64 *qpc) { *qpc=0; return atomic_load(&ticks); }
void *KvpTestAllocate(size_t size)
{
    void *p;
    assert(pthread_mutex_lock(&lock)==0);
    if (block_alloc) {
        allocated=1; assert(pthread_cond_broadcast(&cv)==0);
        while (!resume_alloc) assert(pthread_cond_wait(&cv,&lock)==0);
        block_alloc=0;
    }
    assert(pthread_mutex_unlock(&lock)==0);
    p=calloc(1,size); if(p) atomic_fetch_add(&alloc_count,1); return p;
}
void KvpTestFree(void *p) { atomic_fetch_add(&free_count,1); free(p); }
void KvpTestComplete(PIRP irp) { ++irp->complete; }
BOOLEAN KvpServiceIrpAllowedLab(PIRP irp) { return (BOOLEAN)(irp->RequestorMode==1); }
NDIS_STATUS NdisRegisterDeviceEx(NDIS_HANDLE driver,NDIS_DEVICE_OBJECT_ATTRIBUTES *a,PDEVICE_OBJECT *o,NDIS_HANDLE *r)
{ assert(driver && a); dispatch=a->MajorFunctions; *o=&device; *r=&device; return NDIS_STATUS_SUCCESS; }
VOID NdisDeregisterDeviceEx(NDIS_HANDLE h) { assert(h==&device); }
struct _KVP_NDIS_QUEUE;
void KvpNdisQueueClear(struct _KVP_NDIS_QUEUE *q) { (void)q; }
NDIS_STATUS KvpAdapterCandidatePurge(KVP_INSTANCE_ENTRY_LAB *i) { assert(i==&entry); return NDIS_STATUS_SUCCESS; }
static void write64(UCHAR *p,ULONG64 n) { int i; for(i=0;i<8;i++) p[i]=(UCHAR)(n>>(8*i)); }
static ULONG64 read64(const UCHAR *p) { ULONG64 n=0; int i; for(i=0;i<8;i++) n|=(ULONG64)p[i]<<(8*i); return n; }
static int issue(FILE_OBJECT *f,int major,ULONG code,UCHAR *buf,ULONG in,ULONG out)
{
    IRP irp={0}; int status; irp.stack.MajorFunction=(UCHAR)major; irp.stack.FileObject=f;
    irp.stack.Parameters.DeviceIoControl.IoControlCode=code;
    irp.stack.Parameters.DeviceIoControl.InputBufferLength=in; irp.stack.Parameters.DeviceIoControl.OutputBufferLength=out;
    irp.AssociatedIrp.SystemBuffer=buf; irp.RequestorMode=1;
    status=dispatch[major](&device,&irp); assert(irp.complete==1 && irp.IoStatus.Status==status); return status;
}
static void create_and_bind(void)
{
    UCHAR id[16]={1},mac[6]={2,0,0,0,0,1},b[24]={0}; static int adapter;
    memset(&file,0,sizeof(file)); KvpInstanceEntryInitialize(&entry);
    assert(KvpInstancePublishWithIdentity(&registry,&entry,42,&adapter,id,mac)==NDIS_STATUS_SUCCESS);
    assert(KvpDataCandidateResumeByInstance(&entry)==NDIS_STATUS_SUCCESS);
    assert(issue(&file,IRP_MJ_CREATE,0,NULL,0,0)==STATUS_SUCCESS);
    memcpy(b,"KVB1",4); b[4]=1; write64(b+8,42); write64(b+16,entry.generation);
    assert(issue(&file,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_BIND_LAB,b,24,0)==STATUS_SUCCESS);
    memset(activation,0,sizeof(activation)); memcpy(activation,"KVA1",4); activation[4]=1;
    write64(activation+8,42); write64(activation+16,entry.generation);
    activation[24]=1; activation[40]=2; activation[45]=1; activation[48]=2; activation[64]=3;
    write64(activation+80,10000000);
    atomic_store(&activation_done,0); atomic_store(&cleanup_done,0);
    assert(pthread_mutex_lock(&lock)==0); block_alloc=1; allocated=0; resume_alloc=0; assert(pthread_mutex_unlock(&lock)==0);
}
static void *activate_worker(void *unused)
{ (void)unused; activation_status=issue(&file,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_ACTIVATE_LAB,activation,88,16); atomic_store(&activation_done,1); return NULL; }
static void *cleanup_worker(void *unused)
{ (void)unused; assert(issue(&file,IRP_MJ_CLEANUP,0,NULL,0,0)==STATUS_SUCCESS); atomic_store(&cleanup_done,1); return NULL; }
static void wait_alloc(void)
{ assert(pthread_mutex_lock(&lock)==0); while(!allocated) assert(pthread_cond_wait(&cv,&lock)==0); assert(pthread_mutex_unlock(&lock)==0); }
static void allow_alloc(void)
{ assert(pthread_mutex_lock(&lock)==0); resume_alloc=1; assert(pthread_cond_broadcast(&cv)==0); assert(pthread_mutex_unlock(&lock)==0); }
static void cleanup_and_close(void)
{ assert(issue(&file,IRP_MJ_CLEANUP,0,NULL,0,0)==STATUS_SUCCESS); assert(issue(&file,IRP_MJ_CLOSE,0,NULL,0,0)==STATUS_SUCCESS); }
int main(void)
{
    pthread_t activating, cleaning; UCHAR renew[40], revoke[24]; ULONG64 deadline;
    assert(KvpInstanceRegistryInitialize(&registry,10)==NDIS_STATUS_SUCCESS);
    assert(KvpControlRegisterWithRegistryLab(&device,&control,&registry)==NDIS_STATUS_SUCCESS);
    create_and_bind(); assert(pthread_create(&activating,NULL,activate_worker,NULL)==0); wait_alloc();
    memset(renew,0,sizeof(renew)); memcpy(renew,"KVR1",4); renew[4]=1; renew[8]=3; write64(renew+24,1); write64(renew+32,10000000);
    memset(revoke,0,sizeof(revoke)); memcpy(revoke,"KVX1",4); revoke[4]=1; revoke[8]=3;
    assert(issue(&file,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_RENEW_LAB,renew,40,16)==STATUS_DEVICE_BUSY);
    assert(issue(&file,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_REVOKE_LAB,revoke,24,0)==STATUS_DEVICE_BUSY);
    assert(!atomic_load(&activation_done)); allow_alloc();
    assert(pthread_join(activating,NULL)==0 && activation_status==STATUS_SUCCESS);
    deadline=read64(activation+8); assert(deadline!=0);
    atomic_fetch_add(&ticks,1); write64(renew+24,deadline);
    assert(issue(&file,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_RENEW_LAB,renew,40,16)==STATUS_SUCCESS);
    assert(read64(renew+8)>deadline);
    assert(issue(&file,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_REVOKE_LAB,revoke,24,0)==STATUS_SUCCESS);
    cleanup_and_close(); assert(KvpInstanceWithdrawAndDrain(&registry,&entry)==NDIS_STATUS_SUCCESS);
    assert(pthread_cond_destroy(&entry.users.zero)==0); assert(pthread_mutex_destroy(&entry.users.lock)==0);

    /* CLEANUP closes the binding while KVA is blocked before ownership exists. */
    create_and_bind(); assert(pthread_create(&activating,NULL,activate_worker,NULL)==0); wait_alloc();
    assert(pthread_create(&cleaning,NULL,cleanup_worker,NULL)==0);
    for (;;) { int closed; TEST_FILE_PREFIX *f=(TEST_FILE_PREFIX *)file.FsContext;
        NdisAcquireSpinLock(&f->binding.lock); closed=f->binding.closed; NdisReleaseSpinLock(&f->binding.lock);
        if(closed) break;
        sched_yield(); }
    assert(!atomic_load(&cleanup_done)); allow_alloc();
    assert(pthread_join(activating,NULL)==0 && activation_status==STATUS_ACCESS_DENIED);
    assert(pthread_join(cleaning,NULL)==0 && atomic_load(&cleanup_done));
    assert(issue(&file,IRP_MJ_CLOSE,0,NULL,0,0)==STATUS_SUCCESS);
    assert(KvpInstanceWithdrawAndDrain(&registry,&entry)==NDIS_STATUS_SUCCESS);
    assert(pthread_cond_destroy(&entry.users.zero)==0); assert(pthread_mutex_destroy(&entry.users.lock)==0);

    /* Model Halt/withdraw while KVA is suspended before a short PnP pin. */
    create_and_bind(); assert(pthread_create(&activating,NULL,activate_worker,NULL)==0); wait_alloc();
    KvpDataCandidateStopByInstance(&entry);
    assert(KvpInstanceWithdrawAndDrain(&registry,&entry)==NDIS_STATUS_SUCCESS);
    allow_alloc(); assert(pthread_join(activating,NULL)==0 && activation_status==STATUS_ACCESS_DENIED);
    cleanup_and_close();
    assert(atomic_load(&alloc_count)==atomic_load(&free_count));
    KvpControlDeregisterLab(&control); KvpInstanceRegistryDestroy(&registry);
    puts("LAB_ONLY: KVA concurrent KVR/KVX, CLEANUP et retrait simule; aucun pilote"); return 0;
}
