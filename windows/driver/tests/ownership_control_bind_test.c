/* LAB_ONLY: synthetic FILE_OBJECT, registry and security principal. */
#include "../kvp_control_device_lab.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
static PDRIVER_DISPATCH *dispatch;
static DEVICE_OBJECT device;
static int allowed = 1, allocations, frees;
void *KvpTestAllocate(size_t size) { ++allocations; return calloc(1, size); }
void KvpTestFree(void *p) { ++frees; free(p); }
void KvpTestComplete(PIRP irp) { ++irp->complete; }
BOOLEAN KvpServiceIrpAllowedLab(PIRP irp) { (void)irp; return (BOOLEAN)allowed; }
NDIS_STATUS NdisRegisterDeviceEx(NDIS_HANDLE driver, NDIS_DEVICE_OBJECT_ATTRIBUTES *a,
    PDEVICE_OBJECT *object, NDIS_HANDLE *handle)
{
    assert(driver && a); dispatch=a->MajorFunctions; *object=&device; *handle=&device; return NDIS_STATUS_SUCCESS;
}
VOID NdisDeregisterDeviceEx(NDIS_HANDLE handle) { assert(handle == &device); }
static int issue(FILE_OBJECT *file, int major, ULONG code, UCHAR *buf, ULONG in, ULONG out, ULONG_PTR *written)
{
    IRP irp = {0}; int status;
    irp.stack.MajorFunction=(UCHAR)major; irp.stack.FileObject=file;
    irp.stack.Parameters.DeviceIoControl.IoControlCode=code;
    irp.stack.Parameters.DeviceIoControl.InputBufferLength=in;
    irp.stack.Parameters.DeviceIoControl.OutputBufferLength=out;
    irp.AssociatedIrp.SystemBuffer=buf;
    status=dispatch[major](&device,&irp);
    assert(irp.complete==1 && irp.IoStatus.Status==status);
    *written=irp.IoStatus.Information; return status;
}
static void format(UCHAR *buf, const char *magic, ULONG64 luid, ULONG64 generation)
{
    unsigned i; memset(buf, 0, 24); memcpy(buf, magic, 4); buf[4]=1;
    for (i=0; i<8; ++i) { buf[8+i]=(UCHAR)(luid>>(i*8)); buf[16+i]=(UCHAR)(generation>>(i*8)); }
}
int main(void)
{
    /* BIND mutates local ownership and must require a write-capable handle. */
    assert(((KVP_IOCTL_BIND_LAB >> 14) & 3u) == FILE_WRITE_DATA);
    static KVP_CONTROL_DEVICE_LAB control;
    KVP_INSTANCE_REGISTRY_LAB registry;
    KVP_INSTANCE_ENTRY_LAB old_entry, new_entry, duplicate;
    FILE_OBJECT a={0}, b={0}, stale={0};
    int adapter_a, adapter_b; UCHAR data[48], id[16]={9}, other_id[16]={10};
    UCHAR mac[6]={2,1,2,3,4,5}, other_mac[6]={2,1,2,3,4,6}; ULONG_PTR n; ULONG64 gen;
    assert(KvpInstanceRegistryInitialize(&registry, 0x1000) == NDIS_STATUS_SUCCESS);
    KvpInstanceEntryInitialize(&old_entry); KvpInstanceEntryInitialize(&new_entry);
    KvpInstanceEntryInitialize(&duplicate);
    assert(KvpInstancePublishWithIdentity(&registry,&old_entry,42,&adapter_a,id,mac)==NDIS_STATUS_SUCCESS);
    assert(KvpInstancePublishWithIdentity(&registry,&duplicate,43,&adapter_b,id,other_mac)==NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpInstancePublishWithIdentity(&registry,&duplicate,43,&adapter_b,other_id,mac)==NDIS_STATUS_NOT_ACCEPTED);
    gen=old_entry.generation;
    assert(KvpControlRegisterWithRegistryLab(&device,&control,&registry)==NDIS_STATUS_SUCCESS);
    assert(issue(&a,IRP_MJ_CREATE,0,NULL,0,0,&n)==STATUS_SUCCESS);
    assert(issue(&b,IRP_MJ_CREATE,0,NULL,0,0,&n)==STATUS_SUCCESS);
    format(data,"KVI1",42,0);
    allowed=0; assert(issue(&a,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_INSTANCE_QUERY_LAB,data,16,24,&n)==STATUS_ACCESS_DENIED && n==0);
    allowed=1; data[5]=1;
    assert(issue(&a,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_INSTANCE_QUERY_LAB,data,16,24,&n)==STATUS_INVALID_PARAMETER);
    format(data,"KVI1",42,0);
    assert(issue(&a,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_INSTANCE_QUERY_LAB,data,16,24,&n)==STATUS_SUCCESS && n==24);
    assert(!memcmp(data,"KVO1\1\0\0\0",8) && data[8]==42 && data[16]==(UCHAR)gen);
    format(data,"KVI2",42,0); data[4]=2;
    assert(issue(&a,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_INSTANCE_IDENTITY_LAB,data,16,48,&n)==STATUS_SUCCESS && n==48);
    assert(!memcmp(data,"KVO2\2\0\0\0",8) && data[8]==42 && data[16]==(UCHAR)gen);
    assert(!memcmp(data+24,id,16) && !memcmp(data+40,mac,6) && !data[46] && !data[47]);
    format(data,"KVI2",42,0); data[4]=2;
    assert(issue(&a,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_INSTANCE_IDENTITY_LAB,data,16,47,&n)==STATUS_INVALID_PARAMETER && n==0);
    format(data,"KVB1",42,gen);
    assert(issue(&a,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_BIND_LAB,data,24,0,&n)==STATUS_SUCCESS && n==0);
    assert(issue(&b,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_BIND_LAB,data,24,0,&n)==STATUS_ACCESS_DENIED && n==0);
    assert(issue(&a,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_TX_PULL_LAB,data,24,0,&n)==STATUS_ACCESS_DENIED);
    assert(issue(&a,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_RX_PUSH_LAB,data,24,0,&n)==STATUS_ACCESS_DENIED);
    assert(KvpInstanceWithdrawAndDrain(&registry,&old_entry)==NDIS_STATUS_SUCCESS);
    assert(KvpInstancePublishWithIdentity(&registry,&new_entry,42,&adapter_b,other_id,other_mac)==NDIS_STATUS_SUCCESS);
    assert(issue(&stale,IRP_MJ_CREATE,0,NULL,0,0,&n)==STATUS_SUCCESS);
    assert(issue(&stale,IRP_MJ_DEVICE_CONTROL,KVP_IOCTL_BIND_LAB,data,24,0,&n)==STATUS_ACCESS_DENIED);
    assert(issue(&a,IRP_MJ_CLEANUP,0,NULL,0,0,&n)==STATUS_SUCCESS);
    assert(issue(&a,IRP_MJ_CLOSE,0,NULL,0,0,&n)==STATUS_SUCCESS);
    assert(issue(&b,IRP_MJ_CLEANUP,0,NULL,0,0,&n)==STATUS_SUCCESS);
    assert(issue(&b,IRP_MJ_CLOSE,0,NULL,0,0,&n)==STATUS_SUCCESS);
    assert(issue(&stale,IRP_MJ_CLEANUP,0,NULL,0,0,&n)==STATUS_SUCCESS);
    assert(issue(&stale,IRP_MJ_CLOSE,0,NULL,0,0,&n)==STATUS_SUCCESS);
    assert(allocations==frees);
    assert(KvpInstanceWithdrawAndDrain(&registry,&new_entry)==NDIS_STATUS_SUCCESS);
    KvpControlDeregisterLab(&control); KvpInstanceRegistryDestroy(&registry);
    puts("LAB_ONLY: queried generation, service-only exclusive bind, stale generation and data denial");
    return 0;
}
