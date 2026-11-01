/* LAB_ONLY: fake IRPs, service identity and monotonic time; data remains denied. */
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
static FILE_OBJECT file;
static DEVICE_OBJECT device;
static PDRIVER_DISPATCH *dispatch;
static pthread_mutex_t lock=PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cond=PTHREAD_COND_INITIALIZER;
static _Thread_local int data_thread, time_calls;
static int block_time, time_entered, release_time, revoke_entered, revoke_done;
static atomic_int allocated,freed;
int KeGetCurrentIrql(void) { return 0; }
ULONG64 KeQueryInterruptTimePrecise(ULONG64 *qpc)
{
    *qpc=0;
    if(data_thread && ++time_calls==3) {
        assert(pthread_mutex_lock(&lock)==0);
        if(block_time) {
            time_entered=1; assert(pthread_cond_broadcast(&cond)==0);
            while(!release_time) assert(pthread_cond_wait(&cond,&lock)==0);
        }
        assert(pthread_mutex_unlock(&lock)==0);
    }
    return 100;
}
struct _KVP_NDIS_QUEUE;
void KvpNdisQueueClear(struct _KVP_NDIS_QUEUE *q) { (void)q; }
void *KvpTestAllocate(size_t n) { void *p=calloc(1,n); if(p) atomic_fetch_add(&allocated,1); return p; }
void KvpTestFree(void *p) { atomic_fetch_add(&freed,1); free(p); }
void KvpTestComplete(PIRP irp) { ++irp->complete; }
BOOLEAN KvpServiceIrpAllowedLab(PIRP irp)
{
    if(irp->stack.MajorFunction==IRP_MJ_DEVICE_CONTROL &&
       irp->stack.Parameters.DeviceIoControl.IoControlCode==KVP_IOCTL_SESSION_REVOKE_LAB) {
        assert(pthread_mutex_lock(&lock)==0); revoke_entered=1;
        assert(pthread_cond_broadcast(&cond)==0); assert(pthread_mutex_unlock(&lock)==0);
    }
    return (BOOLEAN)(irp->RequestorMode==1);
}
NDIS_STATUS NdisRegisterDeviceEx(NDIS_HANDLE h,NDIS_DEVICE_OBJECT_ATTRIBUTES *a,PDEVICE_OBJECT *o,NDIS_HANDLE *r)
{ assert(h && a); dispatch=a->MajorFunctions; *o=&device; *r=&device; return NDIS_STATUS_SUCCESS; }
VOID NdisDeregisterDeviceEx(NDIS_HANDLE h) { assert(h==&device); }
static void write64(UCHAR *p,ULONG64 n) { int i; for(i=0;i<8;++i) p[i]=(UCHAR)(n>>(8*i)); }
static int issue(FILE_OBJECT *f,int major,ULONG code,UCHAR *b,ULONG in,ULONG out,int mode)
{
    IRP irp={0}; int status; irp.stack.MajorFunction=(UCHAR)major; irp.stack.FileObject=f;
    irp.stack.Parameters.DeviceIoControl.IoControlCode=code;
    irp.stack.Parameters.DeviceIoControl.InputBufferLength=in; irp.stack.Parameters.DeviceIoControl.OutputBufferLength=out;
    irp.AssociatedIrp.SystemBuffer=b; irp.RequestorMode=mode; irp.IoStatus.Information=999;
    status=dispatch[major](&device,&irp); assert(irp.complete==1 && irp.IoStatus.Status==status);
    if(status!=STATUS_SUCCESS || major!=IRP_MJ_DEVICE_CONTROL) assert(irp.IoStatus.Information==0);
    return status;
}
static void tx(UCHAR *b) { memset(b,0,116); memcpy(b,"KVK1",4); b[4]=1; b[5]=1; b[8]=1; b[24]=2; write64(b+40,instance.generation); }
static void *data_worker(void *unused)
{
    UCHAR b[116]; (void)unused; tx(b); data_thread=1; time_calls=0;
    assert(issue(&file,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_TX_PULL_LAB,b,56,60,1)==STATUS_ACCESS_DENIED);
    return NULL;
}
static void *revoke_worker(void *unused)
{
    UCHAR b[24]={0}; (void)unused; memcpy(b,"KVX1",4); b[4]=1; b[8]=3;
    assert(issue(&file,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_REVOKE_LAB,b,24,0,1)==STATUS_SUCCESS);
    assert(pthread_mutex_lock(&lock)==0); revoke_done=1; assert(pthread_cond_broadcast(&cond)==0); assert(pthread_mutex_unlock(&lock)==0); return NULL;
}
int main(void)
{
    UCHAR id[16]={1},mac[6]={2,0,0,0,0,1},b[116]; int adapter; pthread_t d,r; TEST_FILE *context;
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
    tx(b); assert(issue(&file,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_TX_PULL_LAB,b,56,60,2)==STATUS_ACCESS_DENIED);
    tx(b); assert(issue(&file,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_TX_PULL_LAB,b,56,60,1)==STATUS_ACCESS_DENIED);
    tx(b); b[5]=2; assert(issue(&file,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_TX_PULL_LAB,b,56,60,1)==STATUS_INVALID_PARAMETER);
    tx(b); b[8]=9; assert(issue(&file,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_TX_PULL_LAB,b,56,60,1)==STATUS_INVALID_PARAMETER);
    tx(b); b[24]=9; assert(issue(&file,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_TX_PULL_LAB,b,56,60,1)==STATUS_INVALID_PARAMETER);
    tx(b); write64(b+40,instance.generation+1); assert(issue(&file,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_TX_PULL_LAB,b,56,60,1)==STATUS_INVALID_PARAMETER);
    tx(b); b[5]=2; b[48]=60; assert(issue(&file,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_RX_PUSH_LAB,b,116,0,1)==STATUS_ACCESS_DENIED);
    tx(b); b[5]=2; b[48]=60; assert(issue(&file,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_RX_PUSH_LAB,b,116,1,1)==STATUS_INVALID_PARAMETER);
    context=(TEST_FILE *)file.FsContext; assert(context!=NULL); block_time=1;
    assert(pthread_create(&d,NULL,data_worker,NULL)==0);
    assert(pthread_mutex_lock(&lock)==0); while(!time_entered) assert(pthread_cond_wait(&cond,&lock)==0); assert(pthread_mutex_unlock(&lock)==0);
    assert(pthread_create(&r,NULL,revoke_worker,NULL)==0);
    assert(pthread_mutex_lock(&lock)==0);
    while(!revoke_entered) assert(pthread_cond_wait(&cond,&lock)==0);
    assert(!revoke_done); release_time=1;
    assert(pthread_cond_broadcast(&cond)==0); assert(pthread_mutex_unlock(&lock)==0);
    assert(pthread_join(d,NULL)==0 && pthread_join(r,NULL)==0 && revoke_done);
    tx(b); assert(issue(&file,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_TX_PULL_LAB,b,56,60,1)==STATUS_ACCESS_DENIED);
    assert(issue(&file,IRP_MJ_CLEANUP,0,NULL,0,0,1)==STATUS_SUCCESS);
    assert(issue(&file,IRP_MJ_CLOSE,0,NULL,0,0,1)==STATUS_SUCCESS);
    assert(atomic_load(&allocated)==atomic_load(&freed));
    assert(KvpInstanceWithdrawAndDrain(&registry,&instance)==NDIS_STATUS_SUCCESS);
    KvpControlDeregisterLab(&control); KvpInstanceRegistryDestroy(&registry);
    puts("LAB_ONLY: preflight TX/RX refuse et REVOKE attend la reservation simulee"); return 0;
}
