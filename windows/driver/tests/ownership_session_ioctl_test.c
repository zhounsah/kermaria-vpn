#include "../kvp_control_device_lab.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
static PDRIVER_DISPATCH *dispatch;
static DEVICE_OBJECT device;
static ULONG64 now_ticks=100;
static int allowed=1, allocations, frees;
void *KvpTestAllocate(size_t n) { ++allocations; return calloc(1,n); }
void KvpTestFree(void *p) { ++frees; free(p); }
void KvpTestComplete(PIRP p) { ++p->complete; }
int KeGetCurrentIrql(void) { return 0; }
ULONG64 KeQueryInterruptTimePrecise(ULONG64 *qpc) { *qpc=now_ticks; return now_ticks; }
struct _KVP_NDIS_QUEUE;
void KvpNdisQueueClear(struct _KVP_NDIS_QUEUE *q) { (void)q; }
BOOLEAN KvpServiceIrpAllowedLab(PIRP irp) { (void)irp; return (BOOLEAN)allowed; }
NDIS_STATUS NdisRegisterDeviceEx(NDIS_HANDLE h, NDIS_DEVICE_OBJECT_ATTRIBUTES *a, PDEVICE_OBJECT *o, NDIS_HANDLE *reg)
{ assert(h && a); dispatch=a->MajorFunctions; *o=&device; *reg=&device; return NDIS_STATUS_SUCCESS; }
VOID NdisDeregisterDeviceEx(NDIS_HANDLE h) { assert(h==&device); }
static int issue(FILE_OBJECT *file, int major, ULONG code, UCHAR *buf, ULONG input, ULONG output, ULONG_PTR *info)
{
    IRP irp={0}; int status; irp.stack.MajorFunction=(UCHAR)major; irp.stack.FileObject=file;
    irp.stack.Parameters.DeviceIoControl.IoControlCode=code;
    irp.stack.Parameters.DeviceIoControl.InputBufferLength=input;
    irp.stack.Parameters.DeviceIoControl.OutputBufferLength=output;
    irp.AssociatedIrp.SystemBuffer=buf;
    status=dispatch[major](&device,&irp); assert(irp.complete==1 && irp.IoStatus.Status==status);
    *info=irp.IoStatus.Information; return status;
}
static void write64(UCHAR *b, ULONG64 value) { int i; for (i=0;i<8;++i) b[i]=(UCHAR)(value>>(i*8)); }
static ULONG64 read64(const UCHAR *b) { ULONG64 value=0; int i; for(i=0;i<8;++i) value|=((ULONG64)b[i])<<(i*8); return value; }
static void header(UCHAR *b,const char *magic) { memset(b,0,88); memcpy(b,magic,4); b[4]=1; }
int main(void)
{
    static KVP_CONTROL_DEVICE_LAB control;
    KVP_INSTANCE_REGISTRY_LAB registry; KVP_INSTANCE_ENTRY_LAB instance;
    FILE_OBJECT file={0}; UCHAR id[16]={1}, mac[6]={2,0,0,0,0,1}, org[16]={2}, nonce[16]={3};
    UCHAR data[88]; ULONG_PTR info; ULONG64 deadline, next; int adapter;
    assert(KvpInstanceRegistryInitialize(&registry,1)==NDIS_STATUS_SUCCESS);
    KvpInstanceEntryInitialize(&instance);
    assert(KvpInstancePublishWithIdentity(&registry,&instance,42,&adapter,id,mac)==NDIS_STATUS_SUCCESS);
    assert(KvpControlRegisterWithRegistryLab(&device,&control,&registry)==NDIS_STATUS_SUCCESS);
    assert(issue(&file,IRP_MJ_CREATE,0,NULL,0,0,&info)==STATUS_SUCCESS);
    header(data,"KVB1"); write64(data+8,42); write64(data+16,instance.generation);
    assert(issue(&file,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_BIND_LAB,data,24,0,&info)==STATUS_SUCCESS);
    header(data,"KVA1"); write64(data+8,42); write64(data+16,instance.generation);
    memcpy(data+24,id,16); memcpy(data+40,mac,6); memcpy(data+48,org,16); memcpy(data+64,nonce,16);
    write64(data+80,10000000);
    allowed=0; assert(issue(&file,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_ACTIVATE_LAB,data,88,16,&info)==STATUS_ACCESS_DENIED && !info);
    allowed=1; data[46]=1;
    assert(issue(&file,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_ACTIVATE_LAB,data,88,16,&info)==STATUS_INVALID_PARAMETER && !info);
    data[46]=0;
    assert(issue(&file,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_ACTIVATE_LAB,data,88,15,&info)==STATUS_INVALID_PARAMETER && !info);
    assert(issue(&file,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_ACTIVATE_LAB,data,88,16,&info)==STATUS_SUCCESS && info==16);
    assert(!memcmp(data,"KVR0\1\0\0\0",8)); deadline=read64(data+8); assert(deadline==10000100);
    assert(issue(&file,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_TX_PULL_LAB,data,0,0,&info)==STATUS_INVALID_PARAMETER && !info);
    assert(issue(&file,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_RX_PUSH_LAB,data,0,0,&info)==STATUS_INVALID_PARAMETER && !info);
    header(data,"KVR1"); memcpy(data+8,nonce,16); write64(data+24,deadline); write64(data+32,10000000);
    now_ticks=101;
    assert(issue(&file,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_RENEW_LAB,data,40,16,&info)==STATUS_SUCCESS && info==16);
    next=read64(data+8); assert(next==deadline+1);
    header(data,"KVR1"); memcpy(data+8,nonce,16); write64(data+24,deadline); write64(data+32,10000000);
    assert(issue(&file,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_RENEW_LAB,data,40,16,&info)==STATUS_ACCESS_DENIED && !info);
    header(data,"KVX1"); memcpy(data+8,nonce,16); data[8]^=1;
    assert(issue(&file,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_REVOKE_LAB,data,24,0,&info)==STATUS_ACCESS_DENIED && !info);
    data[8]^=1;
    assert(issue(&file,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_REVOKE_LAB,data,24,0,&info)==STATUS_SUCCESS && !info);
    assert(issue(&file,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_REVOKE_LAB,data,24,0,&info)==STATUS_SUCCESS && !info);
    data[8]^=1;
    assert(issue(&file,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_REVOKE_LAB,data,24,0,&info)==STATUS_ACCESS_DENIED && !info);
    header(data,"KVR1"); memcpy(data+8,nonce,16); write64(data+24,next); write64(data+32,10000000);
    assert(issue(&file,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_SESSION_RENEW_LAB,data,40,16,&info)==STATUS_ACCESS_DENIED && !info);
    assert(issue(&file,IRP_MJ_CLEANUP,0,NULL,0,0,&info)==STATUS_SUCCESS);
    assert(issue(&file,IRP_MJ_CLOSE,0,NULL,0,0,&info)==STATUS_SUCCESS && allocations==frees);
    assert(KvpInstanceWithdrawAndDrain(&registry,&instance)==NDIS_STATUS_SUCCESS);
    KvpControlDeregisterLab(&control); KvpInstanceRegistryDestroy(&registry);
    puts("LAB_ONLY: authenticated session control, validation, replay, revocation; data denied"); return 0;
}
