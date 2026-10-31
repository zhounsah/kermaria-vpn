#include "../kvp_control_device_lab.h"
#include <assert.h>
#include <stdio.h>
#include <wchar.h>
static PDRIVER_DISPATCH *dispatch;
static int registrations, deregistrations;
static DEVICE_OBJECT fake;
NDIS_STATUS NdisRegisterDeviceEx(NDIS_HANDLE driver, NDIS_DEVICE_OBJECT_ATTRIBUTES *a, PDEVICE_OBJECT *object, NDIS_HANDLE *handle)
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
    IRP irp = {0}; irp.stack.MajorFunction = (unsigned char)major;
    irp.stack.Parameters.DeviceIoControl.IoControlCode = code;
    irp.IoStatus.Information = 10;
    int status = dispatch[major](&fake, &irp);
    assert(irp.IoStatus.Status == status && irp.IoStatus.Information == 0 && irp.complete == 1);
    return status;
}
int main(void)
{
    static KVP_CONTROL_DEVICE_LAB control;
    assert(KvpControlRegisterLab(NULL, &control) == NDIS_STATUS_INVALID_DATA);
    assert(KvpControlRegisterLab(&fake, &control) == NDIS_STATUS_SUCCESS);
    assert(KvpControlRegisterLab(&fake, &control) == NDIS_STATUS_INVALID_DATA);
    assert(issue(IRP_MJ_CREATE, 0) == STATUS_ACCESS_DENIED);
    assert(issue(IRP_MJ_DEVICE_CONTROL, KVP_IOCTL_CAPS_LAB) == STATUS_ACCESS_DENIED);
    assert(issue(IRP_MJ_DEVICE_CONTROL, KVP_IOCTL_TX_PULL_LAB) == STATUS_ACCESS_DENIED);
    assert(issue(IRP_MJ_DEVICE_CONTROL, KVP_IOCTL_RX_PUSH_LAB) == STATUS_ACCESS_DENIED);
    assert(issue(IRP_MJ_DEVICE_CONTROL, 0) == STATUS_INVALID_DEVICE_REQUEST);
    assert(issue(IRP_MJ_CLEANUP, 0) == STATUS_SUCCESS);
    assert(issue(IRP_MJ_CLOSE, 0) == STATUS_SUCCESS);
    assert(control.dispatches.active == 0);
    KvpControlDeregisterLab(&control); KvpControlDeregisterLab(&control);
    assert(registrations == 1 && deregistrations == 1);
    assert(issue(IRP_MJ_CREATE, 0) == STATUS_DELETE_PENDING);
    assert(issue(IRP_MJ_DEVICE_CONTROL, KVP_IOCTL_CAPS_LAB) == STATUS_DELETE_PENDING);
    assert(issue(IRP_MJ_CLOSE, 0) == STATUS_SUCCESS);
    assert(KvpControlRegisterLab(&fake, &control) == NDIS_STATUS_INVALID_DATA);
    puts("OK: fail-closed dispatch and stopping with simplified stubs; no concurrency proof");
    return 0;
}
