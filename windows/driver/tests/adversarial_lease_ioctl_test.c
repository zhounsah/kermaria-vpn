/* LAB_ONLY: fake IRPs, fake token decisions and pthread scheduling. */
#include "kvp_control_device_lab.h"
#include "kvp_file_binding_lab.h"
#include <assert.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef struct { EX_RUNDOWN_REF dispatches; KVP_FILE_BINDING_LAB binding; } TEST_FILE;
static DEVICE_OBJECT device;
static KVP_CONTROL_DEVICE_LAB control;
static KVP_INSTANCE_REGISTRY_LAB registry;
static KVP_INSTANCE_ENTRY_LAB instance;
static PDRIVER_DISPATCH *dispatch;
static atomic_uint_fast64_t ticks;
static atomic_int allocated, freed;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cond = PTHREAD_COND_INITIALIZER;
static int block_auth, entered, resume_auth, cleanup_done, close_done;
static FILE_OBJECT racing;
static UCHAR race_request[88];
int KeGetCurrentIrql(void) { return 0; }
ULONG64 KeQueryInterruptTimePrecise(ULONG64 *qpc) { *qpc=0; return atomic_load(&ticks); }
struct _KVP_NDIS_QUEUE;
void KvpNdisQueueClear(struct _KVP_NDIS_QUEUE *queue) { (void)queue; }
void *KvpTestAllocate(size_t n) { void *p = calloc(1,n); if (p) atomic_fetch_add(&allocated,1); return p; }
void KvpTestFree(void *p) { atomic_fetch_add(&freed,1); free(p); }
void KvpTestComplete(PIRP irp) { ++irp->complete; }
BOOLEAN KvpServiceIrpAllowedLab(PIRP irp)
{
    if (irp->stack.MajorFunction == IRP_MJ_DEVICE_CONTROL &&
        irp->stack.Parameters.DeviceIoControl.IoControlCode == KVP_IOCTL_SESSION_ACTIVATE_LAB) {
        assert(pthread_mutex_lock(&lock) == 0);
        if (block_auth) {
            entered = 1; assert(pthread_cond_broadcast(&cond) == 0);
            while (!resume_auth) assert(pthread_cond_wait(&cond,&lock) == 0);
        }
        assert(pthread_mutex_unlock(&lock) == 0);
    }
    /* Simulates the auth result, not actual thread/SID validation. */
    return (BOOLEAN)(irp->RequestorMode == 1);
}
NDIS_STATUS NdisRegisterDeviceEx(NDIS_HANDLE d, NDIS_DEVICE_OBJECT_ATTRIBUTES *a,
    PDEVICE_OBJECT *object, NDIS_HANDLE *handle)
{ assert(d && a); dispatch = a->MajorFunctions; *object = &device; *handle = &device; return NDIS_STATUS_SUCCESS; }
VOID NdisDeregisterDeviceEx(NDIS_HANDLE h) { assert(h == &device); }
static void write64(UCHAR *p, ULONG64 n) { unsigned i; for (i=0;i<8;++i) p[i]=(UCHAR)(n>>(8*i)); }
static ULONG64 read64(const UCHAR *p) { ULONG64 n=0; unsigned i; for(i=0;i<8;++i) n|=((ULONG64)p[i])<<(8*i); return n; }
static NTSTATUS issue(FILE_OBJECT *file, int major, ULONG code, UCHAR *buf, ULONG input, ULONG output, int mode, ULONG *info)
{
    IRP irp={0}; NTSTATUS result;
    irp.stack.MajorFunction=(UCHAR)major; irp.stack.FileObject=file;
    irp.stack.Parameters.DeviceIoControl.IoControlCode=code;
    irp.stack.Parameters.DeviceIoControl.InputBufferLength=input;
    irp.stack.Parameters.DeviceIoControl.OutputBufferLength=output;
    irp.AssociatedIrp.SystemBuffer=buf; irp.RequestorMode=mode; irp.IoStatus.Information=999;
    result=dispatch[major](&device,&irp);
    assert(irp.complete==1 && irp.IoStatus.Status==result);
    if (result!=STATUS_SUCCESS || major!=IRP_MJ_DEVICE_CONTROL) assert(irp.IoStatus.Information==0);
    if (info) *info=irp.IoStatus.Information;
    return result;
}
static void bind_file(FILE_OBJECT *file)
{
    UCHAR b[24]={0}; memcpy(b,"KVB1",4); b[4]=1; write64(b+8,42); write64(b+16,instance.generation);
    assert(issue(file,IRP_MJ_CREATE,0,NULL,0,0,1,NULL)==STATUS_SUCCESS);
    assert(issue(file,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_BIND_LAB,b,24,0,1,NULL)==STATUS_SUCCESS);
}
static void activate(UCHAR *b, ULONG64 generation)
{
    memset(b,0,88); memcpy(b,"KVA1",4); b[4]=1; write64(b+8,42); write64(b+16,generation);
    b[24]=1; b[40]=2; b[45]=1; b[48]=2; b[64]=3; write64(b+80,10000000);
}
static void renewal(UCHAR *b, ULONG64 previous, UCHAR nonce)
{ memset(b,0,40); memcpy(b,"KVR1",4); b[4]=1; b[8]=nonce; write64(b+24,previous); write64(b+32,10000000); }
static void revocation(UCHAR *b, UCHAR nonce)
{ memset(b,0,24); memcpy(b,"KVX1",4); b[4]=1; b[8]=nonce; }
static void close_file(FILE_OBJECT *file)
{
    assert(issue(file,IRP_MJ_CLEANUP,0,NULL,0,0,1,NULL)==STATUS_SUCCESS);
    assert(issue(file,IRP_MJ_CLOSE,0,NULL,0,0,1,NULL)==STATUS_SUCCESS && !file->FsContext);
}
static void *activate_worker(void *unused)
{ (void)unused; assert(issue(&racing,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_ACTIVATE_LAB,race_request,88,16,1,NULL)==STATUS_ACCESS_DENIED); return NULL; }
static void *cleanup_worker(void *unused)
{
    (void)unused; assert(issue(&racing,IRP_MJ_CLEANUP,0,NULL,0,0,1,NULL)==STATUS_SUCCESS);
    assert(pthread_mutex_lock(&lock)==0); cleanup_done=1; assert(pthread_cond_broadcast(&cond)==0); assert(pthread_mutex_unlock(&lock)==0); return NULL;
}
static void *close_worker(void *unused)
{
    (void)unused; assert(issue(&racing,IRP_MJ_CLOSE,0,NULL,0,0,1,NULL)==STATUS_SUCCESS);
    assert(pthread_mutex_lock(&lock)==0); close_done=1; assert(pthread_cond_broadcast(&cond)==0); assert(pthread_mutex_unlock(&lock)==0); return NULL;
}
int main(void)
{
    FILE_OBJECT file={0}, bad={0}, bad_id={0}, bad_mac={0}, expired={0}, unbound={0}; UCHAR id[16]={1}, mac[6]={2,0,0,0,0,1};
    UCHAR buf[104], saved[88]; ULONG info; ULONG64 first, second; int adapter; unsigned i;
    pthread_t a,c,d; TEST_FILE *context;
    assert(KvpInstanceRegistryInitialize(&registry,10)==NDIS_STATUS_SUCCESS);
    KvpInstanceEntryInitialize(&instance);
    assert(KvpInstancePublishWithIdentity(&registry,&instance,42,&adapter,id,mac)==NDIS_STATUS_SUCCESS);
    assert(KvpControlRegisterWithRegistryLab(&device,&control,&registry)==NDIS_STATUS_SUCCESS);
    assert(issue(&unbound,IRP_MJ_CREATE,0,NULL,0,0,1,NULL)==STATUS_SUCCESS);
    activate(buf,instance.generation);
    assert(issue(&unbound,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_ACTIVATE_LAB,buf,88,16,1,NULL)==STATUS_ACCESS_DENIED);
    close_file(&unbound);
    bind_file(&bad); activate(buf,instance.generation+1);
    assert(issue(&bad,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_ACTIVATE_LAB,buf,88,16,1,NULL)==STATUS_ACCESS_DENIED);
    close_file(&bad);
    bind_file(&bad_id); activate(buf,instance.generation); buf[24]^=1;
    assert(issue(&bad_id,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_ACTIVATE_LAB,buf,88,16,1,NULL)==STATUS_ACCESS_DENIED);
    close_file(&bad_id);
    bind_file(&bad_mac); activate(buf,instance.generation); buf[45]^=1;
    assert(issue(&bad_mac,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_ACTIVATE_LAB,buf,88,16,1,NULL)==STATUS_ACCESS_DENIED);
    close_file(&bad_mac);
    bind_file(&file); activate(buf,instance.generation); memcpy(saved,buf,88);
    assert(issue(&file,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_ACTIVATE_LAB,buf,88,16,2,NULL)==STATUS_ACCESS_DENIED);
    for(i=0;i<8;++i) {
        buf[i]^=0x80;
        assert(issue(&file,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_ACTIVATE_LAB,buf,88,16,1,NULL)==STATUS_INVALID_PARAMETER);
        buf[i]^=0x80;
    }
    buf[46]=1; assert(issue(&file,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_ACTIVATE_LAB,buf,88,16,1,NULL)==STATUS_INVALID_PARAMETER); buf[46]=0;
    buf[47]=1; assert(issue(&file,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_ACTIVATE_LAB,buf,88,16,1,NULL)==STATUS_INVALID_PARAMETER); buf[47]=0;
    assert(issue(&file,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_ACTIVATE_LAB,buf,87,16,1,NULL)==STATUS_INVALID_PARAMETER);
    assert(issue(&file,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_ACTIVATE_LAB,buf,88,15,1,NULL)==STATUS_INVALID_PARAMETER);
    assert(!memcmp(buf,saved,88)); memset(buf+88,0xa5,16); atomic_store(&ticks,100);
    assert(issue(&file,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_ACTIVATE_LAB,buf,88,104,1,&info)==STATUS_SUCCESS && info==16);
    assert(!memcmp(buf,"KVR0\1\0\0\0",8)); first=read64(buf+8); assert(first==10000100);
    for(i=88;i<104;++i) assert(buf[i]==0xa5);
    activate(buf,instance.generation);
    assert(issue(&file,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_ACTIVATE_LAB,buf,88,16,1,NULL)==STATUS_ACCESS_DENIED);
    renewal(buf,first,4); atomic_store(&ticks,101);
    assert(issue(&file,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_RENEW_LAB,buf,40,16,1,NULL)==STATUS_ACCESS_DENIED);
    renewal(buf,first,3);
    assert(issue(&file,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_RENEW_LAB,buf,40,16,1,&info)==STATUS_SUCCESS && info==16);
    assert(!memcmp(buf,"KVR0\1\0\0\0",8)); second=read64(buf+8); assert(second==first+1);
    renewal(buf,first,3);
    assert(issue(&file,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_RENEW_LAB,buf,40,16,1,NULL)==STATUS_ACCESS_DENIED);
    revocation(buf,4);
    assert(issue(&file,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_REVOKE_LAB,buf,24,0,1,NULL)==STATUS_ACCESS_DENIED);
    revocation(buf,3);
    assert(issue(&file,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_TX_PULL_LAB,buf,24,16,1,NULL)==STATUS_INVALID_PARAMETER);
    assert(issue(&file,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_RX_PUSH_LAB,buf,24,0,1,NULL)==STATUS_INVALID_PARAMETER);
    assert(issue(&file,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_REVOKE_LAB,buf,24,0,1,NULL)==STATUS_SUCCESS);
    assert(issue(&file,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_REVOKE_LAB,buf,24,0,1,NULL)==STATUS_SUCCESS);
    revocation(buf,4);
    assert(issue(&file,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_REVOKE_LAB,buf,24,0,1,NULL)==STATUS_ACCESS_DENIED);
    close_file(&file);
    bind_file(&expired); activate(buf,instance.generation); atomic_store(&ticks,200);
    assert(issue(&expired,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_ACTIVATE_LAB,buf,88,16,1,NULL)==STATUS_SUCCESS);
    first=read64(buf+8); renewal(buf,first,3); atomic_store(&ticks,first);
    assert(issue(&expired,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_RENEW_LAB,buf,40,16,1,NULL)==STATUS_ACCESS_DENIED);
    assert(issue(&expired,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_TX_PULL_LAB,buf,40,16,1,NULL)==STATUS_ACCESS_DENIED);
    close_file(&expired);
    bind_file(&racing); activate(race_request,instance.generation); context=(TEST_FILE *)racing.FsContext;
    block_auth=1; assert(pthread_create(&a,NULL,activate_worker,NULL)==0);
    assert(pthread_mutex_lock(&lock)==0); while(!entered) assert(pthread_cond_wait(&cond,&lock)==0); assert(pthread_mutex_unlock(&lock)==0);
    assert(pthread_create(&c,NULL,cleanup_worker,NULL)==0);
    for(;;) { int closed; NdisAcquireSpinLock(&context->binding.lock); closed=context->binding.closed; NdisReleaseSpinLock(&context->binding.lock); if(closed) break; sched_yield(); }
    assert(pthread_create(&d,NULL,close_worker,NULL)==0);
    for(;;) { int detached; NdisAcquireSpinLock(&control.file_lock); detached=racing.FsContext==NULL; NdisReleaseSpinLock(&control.file_lock); if(detached) break; sched_yield(); }
    assert(pthread_mutex_lock(&lock)==0); assert(!cleanup_done && !close_done); resume_auth=1;
    assert(pthread_cond_broadcast(&cond)==0); assert(pthread_mutex_unlock(&lock)==0);
    assert(pthread_join(a,NULL)==0 && pthread_join(c,NULL)==0 && pthread_join(d,NULL)==0);
    assert(cleanup_done && close_done && atomic_load(&allocated)==atomic_load(&freed));
    KvpControlDeregisterLab(&control);
    assert(KvpInstanceWithdrawAndDrain(&registry,&instance)==NDIS_STATUS_SUCCESS); KvpInstanceRegistryDestroy(&registry);
    puts("LAB_ONLY: IOCTL bail, alias buffered et fermetures concurrentes simules"); return 0;
}
