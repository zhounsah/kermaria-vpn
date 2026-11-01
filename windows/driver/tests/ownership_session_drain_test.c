/* LAB_ONLY: model competition between REVOKE, CLEANUP, CLOSE and an admitted
 * reservation. The real data path remains disconnected. */
#include "../kvp_control_device_lab.h"
#include "../kvp_session_state_lab.h"
#include <assert.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
typedef struct { EX_RUNDOWN_REF dispatches; KVP_FILE_BINDING_LAB binding; KVP_SESSION_STATE_LAB session; } FILE_PREFIX;
static DEVICE_OBJECT device;
static FILE_OBJECT file;
static PDRIVER_DISPATCH *dispatch;
static int allocations, frees;
static pthread_mutex_t lock=PTHREAD_MUTEX_INITIALIZER;
static int revoke_done, cleanup_done, close_done;
void *KvpTestAllocate(size_t n) { ++allocations; return calloc(1,n); }
void KvpTestFree(void *p) { pthread_mutex_lock(&lock); ++frees; pthread_mutex_unlock(&lock); free(p); }
void KvpTestComplete(PIRP p) { ++p->complete; }
int KeGetCurrentIrql(void) { return 0; }
ULONG64 KeQueryInterruptTimePrecise(ULONG64 *qpc) { *qpc=100; return 100; }
void KvpNdisQueueClear(struct _KVP_NDIS_QUEUE *q) { (void)q; }
BOOLEAN KvpServiceIrpAllowedLab(PIRP p) { (void)p; return TRUE; }
NDIS_STATUS NdisRegisterDeviceEx(NDIS_HANDLE h, NDIS_DEVICE_OBJECT_ATTRIBUTES *a, PDEVICE_OBJECT *o, NDIS_HANDLE *r)
{ assert(h && a); dispatch=a->MajorFunctions; *o=&device; *r=&device; return NDIS_STATUS_SUCCESS; }
VOID NdisDeregisterDeviceEx(NDIS_HANDLE h) { assert(h==&device); }
static NTSTATUS issue(int major, ULONG code, UCHAR *buf, ULONG in, ULONG out)
{
    IRP irp={0}; NTSTATUS status;
    irp.stack.MajorFunction=(UCHAR)major; irp.stack.FileObject=&file;
    irp.stack.Parameters.DeviceIoControl.IoControlCode=code;
    irp.stack.Parameters.DeviceIoControl.InputBufferLength=in;
    irp.stack.Parameters.DeviceIoControl.OutputBufferLength=out;
    irp.AssociatedIrp.SystemBuffer=buf;
    status=dispatch[major](&device,&irp); assert(irp.complete==1 && irp.IoStatus.Status==status); return status;
}
static void write64(UCHAR *p,ULONG64 value) { int i; for(i=0;i<8;++i) p[i]=(UCHAR)(value>>(8*i)); }
static void header(UCHAR *p,const char *magic) { memset(p,0,88); memcpy(p,magic,4); p[4]=1; }
static void *do_revoke(void *unused)
{
    UCHAR b[88]; (void)unused; header(b,"KVX1"); b[8]=3;
    assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_REVOKE_LAB,b,24,0)==STATUS_SUCCESS);
    pthread_mutex_lock(&lock); revoke_done=1; pthread_mutex_unlock(&lock); return NULL;
}
static void *do_cleanup(void *unused)
{
    (void)unused; assert(issue(IRP_MJ_CLEANUP,0,NULL,0,0)==STATUS_SUCCESS);
    pthread_mutex_lock(&lock); cleanup_done=1; pthread_mutex_unlock(&lock); return NULL;
}
static void *do_close(void *unused)
{
    (void)unused; assert(issue(IRP_MJ_CLOSE,0,NULL,0,0)==STATUS_SUCCESS);
    pthread_mutex_lock(&lock); close_done=1; pthread_mutex_unlock(&lock); return NULL;
}
int main(void)
{
    static KVP_CONTROL_DEVICE_LAB control;
    KVP_INSTANCE_REGISTRY_LAB registry; KVP_INSTANCE_ENTRY_LAB instance;
    KVP_SESSION_RESERVATION_LAB reservation;
    UCHAR id[16]={1}, mac[6]={2,0,0,0,0,1}, b[88];
    int adapter; FILE_PREFIX *ctx; pthread_t revoker, cleaner, closer;
    assert(KvpInstanceRegistryInitialize(&registry,1)==NDIS_STATUS_SUCCESS);
    KvpInstanceEntryInitialize(&instance);
    assert(KvpInstancePublishWithIdentity(&registry,&instance,42,&adapter,id,mac)==NDIS_STATUS_SUCCESS);
    assert(KvpControlRegisterWithRegistryLab(&device,&control,&registry)==NDIS_STATUS_SUCCESS);
    assert(issue(IRP_MJ_CREATE,0,NULL,0,0)==STATUS_SUCCESS);
    header(b,"KVB1"); write64(b+8,42); write64(b+16,instance.generation);
    assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_BIND_LAB,b,24,0)==STATUS_SUCCESS);
    header(b,"KVA1"); write64(b+8,42); write64(b+16,instance.generation);
    memcpy(b+24,id,16); memcpy(b+40,mac,6); b[48]=2; b[64]=3; write64(b+80,10000000);
    assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_ACTIVATE_LAB,b,88,16)==STATUS_SUCCESS);
    ctx=(FILE_PREFIX *)file.FsContext;
    assert(KvpSessionStateReserve(&ctx->session,&reservation)==NDIS_STATUS_SUCCESS);
    assert(pthread_create(&revoker,NULL,do_revoke,NULL)==0);
    for (;;) {
        int started; NdisAcquireSpinLock(&ctx->session.lock); started=ctx->session.drain_started; NdisReleaseSpinLock(&ctx->session.lock);
        if (started) break;
        sched_yield();
    }
    header(b,"KVX1"); b[8]=3;
    assert(issue(IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_REVOKE_LAB,b,24,0)==STATUS_DEVICE_BUSY);
    assert(pthread_create(&cleaner,NULL,do_cleanup,NULL)==0);
    for (;;) {
        int closed; NdisAcquireSpinLock(&ctx->binding.lock); closed=ctx->binding.closed; NdisReleaseSpinLock(&ctx->binding.lock);
        if (closed) break;
        sched_yield();
    }
    assert(pthread_create(&closer,NULL,do_close,NULL)==0);
    for (;;) {
        int detached; NdisAcquireSpinLock(&control.file_lock); detached=file.FsContext==NULL; NdisReleaseSpinLock(&control.file_lock);
        if (detached) break;
        sched_yield();
    }
    pthread_mutex_lock(&lock); assert(!revoke_done && !cleanup_done && !close_done && !frees); pthread_mutex_unlock(&lock);
    KvpSessionStateRelease(&reservation);
    assert(pthread_join(revoker,NULL)==0 && pthread_join(cleaner,NULL)==0 && pthread_join(closer,NULL)==0);
    assert(revoke_done && cleanup_done && close_done && allocations==frees);
    assert(KvpInstanceWithdrawAndDrain(&registry,&instance)==NDIS_STATUS_SUCCESS);
    KvpControlDeregisterLab(&control); KvpInstanceRegistryDestroy(&registry);
    puts("LAB_ONLY: competing revoke/cleanup/close waits for reserved operation"); return 0;
}
