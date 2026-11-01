#include "../kvp_control_device_lab.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>
static PDRIVER_DISPATCH *dispatch;
static int registrations, deregistrations, service_allowed, requestor_mode = 1;
static DEVICE_OBJECT fake;
static FILE_OBJECT file;
static UCHAR caps[17] = {'K','V','Q','1',1,0,0,0};

BOOLEAN KvpServiceIrpAllowedLab(PIRP irp)
{
    return (BOOLEAN)(service_allowed && irp->RequestorMode == 1);
}
NDIS_STATUS NdisRegisterDeviceEx(NDIS_HANDLE driver, NDIS_DEVICE_OBJECT_ATTRIBUTES *a,
                                  PDEVICE_OBJECT *object, NDIS_HANDLE *handle)
{
    assert(driver && a->DeviceName && a->SymbolicName && a->DefaultSDDLString);
    assert(wcscmp(a->DefaultSDDLString->Buffer, L"D:P(A;;GA;;;SY)") == 0);
    assert(a->MajorFunctions[IRP_MJ_MAXIMUM_FUNCTION] == NULL);
    dispatch = a->MajorFunctions; *object = &fake; *handle = &fake; ++registrations;
    return NDIS_STATUS_SUCCESS;
}
VOID NdisDeregisterDeviceEx(NDIS_HANDLE handle) { assert(handle == &fake); ++deregistrations; }
static int issue(int major, ULONG code)
{
    IRP irp = {0};
    int status;
    irp.stack.MajorFunction = (unsigned char)major;
    irp.stack.FileObject = &file;
    irp.stack.Parameters.DeviceIoControl.IoControlCode = code;
    irp.stack.Parameters.DeviceIoControl.InputBufferLength = 8;
    irp.stack.Parameters.DeviceIoControl.OutputBufferLength = 16;
    irp.AssociatedIrp.SystemBuffer = caps;
    irp.RequestorMode = requestor_mode;
    irp.IoStatus.Information = 10;
    status = dispatch[major](&fake, &irp);
    assert(irp.IoStatus.Status == status && irp.complete == 1);
    assert(irp.IoStatus.Information == (status == STATUS_SUCCESS &&
           major == IRP_MJ_DEVICE_CONTROL ? 16u : 0u));
    return status;
}
int main(void)
{
    static KVP_CONTROL_DEVICE_LAB control;
    assert(KvpControlRegisterLab(NULL, &control) == NDIS_STATUS_INVALID_DATA);
    assert(KvpControlRegisterLab(&fake, &control) == NDIS_STATUS_SUCCESS);
    assert(KvpControlRegisterLab(&fake, &control) == NDIS_STATUS_INVALID_DATA);
    assert(issue(IRP_MJ_DEVICE_CONTROL, KVP_IOCTL_CAPS_LAB) == STATUS_ACCESS_DENIED);
    assert(issue(IRP_MJ_CREATE, 0) == STATUS_ACCESS_DENIED);
    assert(file.FsContext == NULL);
    service_allowed = 1; requestor_mode = 0;
    assert(issue(IRP_MJ_CREATE, 0) == STATUS_ACCESS_DENIED);
    requestor_mode = 1;
    file.FileName.Length = 2;
    assert(issue(IRP_MJ_CREATE, 0) == STATUS_ACCESS_DENIED);
    file.FileName.Length = 0;
    assert(issue(IRP_MJ_CREATE, 0) == STATUS_SUCCESS);
    assert(file.FsContext == &control);
    assert(issue(IRP_MJ_CREATE, 0) == STATUS_ACCESS_DENIED);
    service_allowed = 0; /* duplicated handle in a different caller */
    assert(issue(IRP_MJ_DEVICE_CONTROL, KVP_IOCTL_CAPS_LAB) == STATUS_ACCESS_DENIED);
    service_allowed = 1;
    assert(issue(IRP_MJ_DEVICE_CONTROL, KVP_IOCTL_CAPS_LAB) == STATUS_SUCCESS);
    assert(memcmp(caps,"KVC1\1\0\0\0\0\0\0\0\0\0\0\0",16) == 0);
    memcpy(caps,"KVQ1\1\0\0\0",8);
    caps[0] = 'X';
    assert(issue(IRP_MJ_DEVICE_CONTROL, KVP_IOCTL_CAPS_LAB) == STATUS_INVALID_PARAMETER);
    caps[0] = 'K';
    assert(issue(IRP_MJ_DEVICE_CONTROL, KVP_IOCTL_TX_PULL_LAB) == STATUS_ACCESS_DENIED);
    assert(issue(IRP_MJ_DEVICE_CONTROL, KVP_IOCTL_RX_PUSH_LAB) == STATUS_ACCESS_DENIED);
    assert(issue(IRP_MJ_DEVICE_CONTROL, 0) == STATUS_INVALID_DEVICE_REQUEST);
    assert(issue(IRP_MJ_CLEANUP, 0) == STATUS_SUCCESS);
    assert(file.FsContext == NULL);
    assert(issue(IRP_MJ_DEVICE_CONTROL, KVP_IOCTL_CAPS_LAB) == STATUS_ACCESS_DENIED);
    assert(issue(IRP_MJ_CLOSE, 0) == STATUS_SUCCESS);
    assert(control.dispatches.active == 0);
    KvpControlDeregisterLab(&control); KvpControlDeregisterLab(&control);
    assert(registrations == 1 && deregistrations == 1);
    assert(issue(IRP_MJ_CREATE, 0) == STATUS_DELETE_PENDING);
    assert(issue(IRP_MJ_DEVICE_CONTROL, KVP_IOCTL_CAPS_LAB) == STATUS_DELETE_PENDING);
    assert(issue(IRP_MJ_CLOSE, 0) == STATUS_SUCCESS);
    assert(KvpControlRegisterLab(&fake, &control) == NDIS_STATUS_INVALID_DATA);
    puts("OK: service-only caps, per-request check, closed data and teardown with stubs");
    return 0;
}
