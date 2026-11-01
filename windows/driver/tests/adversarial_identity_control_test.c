/* LAB_ONLY: stubs simulate IRPs, authentication and registry synchronization. */
#include "kvp_control_device_lab.h"
#include <assert.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static DEVICE_OBJECT device;
static PDRIVER_DISPATCH *dispatch;
static KVP_INSTANCE_REGISTRY_LAB registry;
static atomic_int start;
void *KvpTestAllocate(size_t n) { return calloc(1, n); }
void KvpTestFree(void *p) { free(p); }
void KvpTestComplete(PIRP irp) { ++irp->complete; }
BOOLEAN KvpServiceIrpAllowedLab(PIRP irp) { return (BOOLEAN)(irp->RequestorMode == 1); }
NDIS_STATUS NdisRegisterDeviceEx(NDIS_HANDLE driver, NDIS_DEVICE_OBJECT_ATTRIBUTES *a,
    PDEVICE_OBJECT *object, NDIS_HANDLE *handle)
{ assert(driver && a); dispatch = a->MajorFunctions; *object = &device; *handle = &device; return NDIS_STATUS_SUCCESS; }
VOID NdisDeregisterDeviceEx(NDIS_HANDLE handle) { assert(handle == &device); }
static NTSTATUS issue(FILE_OBJECT *file, int major, ULONG code, UCHAR *buffer,
    ULONG in_length, ULONG out_length, int mode, ULONG *information)
{
    IRP irp = {0}; NTSTATUS result;
    irp.stack.MajorFunction = (UCHAR)major; irp.stack.FileObject = file;
    irp.stack.Parameters.DeviceIoControl.IoControlCode = code;
    irp.stack.Parameters.DeviceIoControl.InputBufferLength = in_length;
    irp.stack.Parameters.DeviceIoControl.OutputBufferLength = out_length;
    irp.AssociatedIrp.SystemBuffer = buffer; irp.RequestorMode = mode;
    irp.IoStatus.Information = 999;
    result = dispatch[major](&device, &irp);
    assert(irp.complete == 1 && irp.IoStatus.Status == result);
    if (result != STATUS_SUCCESS || major != IRP_MJ_DEVICE_CONTROL) assert(irp.IoStatus.Information == 0);
    if (information) *information = irp.IoStatus.Information;
    return result;
}
static void encode(UCHAR *p, ULONG64 value)
{ unsigned i; for (i = 0; i < 8; ++i) p[i] = (UCHAR)(value >> (i * 8)); }
static void query(UCHAR p[48], const char *magic, UCHAR version, ULONG64 luid)
{ memset(p, 0xa5, 48); memcpy(p, magic, 4); p[4] = version; p[5] = p[6] = p[7] = 0; encode(p + 8, luid); }
typedef struct { KVP_INSTANCE_ENTRY_LAB entry; UCHAR id[16], mac[6]; ULONG64 luid; int adapter; NDIS_STATUS result; } CANDIDATE;
static void *publish(void *arg)
{
    CANDIDATE *c = arg; while (!atomic_load(&start)) sched_yield();
    c->result = KvpInstancePublishWithIdentity(&registry, &c->entry, c->luid, &c->adapter, c->id, c->mac);
    return NULL;
}
int main(void)
{
    static KVP_CONTROL_DEVICE_LAB control;
    FILE_OBJECT file = {0}; CANDIDATE a = {0}, b = {0}, invalid = {0};
    UCHAR buffer[48], want[48]; ULONG information; pthread_t ta, tb; unsigned i;
    assert(KvpInstanceRegistryInitialize(&registry, 100) == NDIS_STATUS_SUCCESS);
    KvpInstanceEntryInitialize(&a.entry); KvpInstanceEntryInitialize(&b.entry); KvpInstanceEntryInitialize(&invalid.entry);
    a.luid = 41; b.luid = 42; a.id[0] = b.id[0] = 9; a.mac[0] = b.mac[0] = 2; a.mac[5] = 1; b.mac[5] = 2;
    assert(KvpInstancePublishWithIdentity(&registry, &invalid.entry, 1, &invalid.adapter, invalid.id, a.mac) == NDIS_STATUS_INVALID_DATA);
    invalid.id[0] = 8; memset(invalid.mac, 0xff, 6);
    assert(KvpInstancePublishWithIdentity(&registry, &invalid.entry, 1, &invalid.adapter, invalid.id, invalid.mac) == NDIS_STATUS_INVALID_DATA);
    memset(invalid.mac, 0, 6);
    assert(KvpInstancePublishWithIdentity(&registry, &invalid.entry, 1, &invalid.adapter, invalid.id, invalid.mac) == NDIS_STATUS_INVALID_DATA);
    assert(pthread_create(&ta, NULL, publish, &a) == 0); assert(pthread_create(&tb, NULL, publish, &b) == 0);
    atomic_store(&start, 1); assert(pthread_join(ta, NULL) == 0); assert(pthread_join(tb, NULL) == 0);
    assert((a.result == NDIS_STATUS_SUCCESS) != (b.result == NDIS_STATUS_SUCCESS));
    if (b.result == NDIS_STATUS_SUCCESS) {
        assert(KvpInstanceWithdrawAndDrain(&registry, &b.entry) == NDIS_STATUS_SUCCESS);
        assert(KvpInstancePublishWithIdentity(&registry, &a.entry, a.luid, &a.adapter, a.id, a.mac) == NDIS_STATUS_SUCCESS);
    }
    /* Different opaque ID cannot make a duplicate active MAC acceptable. */
    invalid.id[0] = 8; memcpy(invalid.mac, a.mac, 6);
    assert(KvpInstancePublishWithIdentity(&registry, &invalid.entry, 99, &invalid.adapter, invalid.id, invalid.mac) == NDIS_STATUS_NOT_ACCEPTED);
    invalid.mac[5] = 77;
    assert(KvpInstancePublishWithIdentity(&registry, &invalid.entry, 99, &invalid.adapter, invalid.id, invalid.mac) == NDIS_STATUS_SUCCESS);
    assert(KvpControlRegisterWithRegistryLab(&device, &control, &registry) == NDIS_STATUS_SUCCESS);
    assert(issue(&file, IRP_MJ_CREATE, 0, NULL, 0, 0, 1, NULL) == STATUS_SUCCESS);
    query(buffer, "KVI2", 2, a.luid);
    assert(issue(&file, IRP_MJ_DEVICE_CONTROL, KVP_IOCTL_INSTANCE_IDENTITY_LAB, buffer, 16, 48, 2, NULL) == STATUS_ACCESS_DENIED);
    assert(issue(&file, IRP_MJ_DEVICE_CONTROL, KVP_IOCTL_INSTANCE_IDENTITY_LAB, buffer, 16, 47, 1, NULL) == STATUS_INVALID_PARAMETER);
    for (i = 0; i < 8; ++i) {
        buffer[i] ^= 0x80;
        assert(issue(&file, IRP_MJ_DEVICE_CONTROL, KVP_IOCTL_INSTANCE_IDENTITY_LAB, buffer, 16, 48, 1, NULL) == STATUS_INVALID_PARAMETER);
        buffer[i] ^= 0x80;
    }
    assert(issue(&file, IRP_MJ_DEVICE_CONTROL, KVP_IOCTL_INSTANCE_IDENTITY_LAB, buffer, 16, 48, 1, &information) == STATUS_SUCCESS && information == 48);
    memset(want, 0, sizeof(want)); memcpy(want, "KVO2", 4); want[4] = 2; encode(want+8, a.luid); encode(want+16, a.entry.generation);
    memcpy(want+24, a.id, 16); memcpy(want+40, a.mac, 6); assert(memcmp(buffer, want, 48) == 0);
    query(buffer, "KVI1", 1, a.luid);
    assert(issue(&file, IRP_MJ_DEVICE_CONTROL, KVP_IOCTL_INSTANCE_IDENTITY_LAB, buffer, 16, 48, 1, NULL) == STATUS_INVALID_PARAMETER);
    assert(issue(&file, IRP_MJ_DEVICE_CONTROL, KVP_IOCTL_INSTANCE_QUERY_LAB, buffer, 16, 24, 1, &information) == STATUS_SUCCESS && information == 24);
    query(buffer, "KVI2", 2, 777);
    assert(issue(&file, IRP_MJ_DEVICE_CONTROL, KVP_IOCTL_INSTANCE_IDENTITY_LAB, buffer, 16, 48, 1, NULL) == STATUS_NOT_FOUND);
    assert(issue(&file, IRP_MJ_CLEANUP, 0, NULL, 0, 0, 1, NULL) == STATUS_SUCCESS);
    assert(issue(&file, IRP_MJ_CLOSE, 0, NULL, 0, 0, 1, NULL) == STATUS_SUCCESS);
    KvpControlDeregisterLab(&control);
    assert(KvpInstanceWithdrawAndDrain(&registry, &a.entry) == NDIS_STATUS_SUCCESS);
    assert(KvpInstanceWithdrawAndDrain(&registry, &invalid.entry) == NDIS_STATUS_SUCCESS);
    KvpInstanceRegistryDestroy(&registry);
    puts("LAB_ONLY: identite PnP controlee, collisions et protocole simules"); return 0;
}
