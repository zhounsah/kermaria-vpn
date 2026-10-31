#include "../kvp_control_device_lab.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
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
static int issue(IRP *irp, int major, FILE_OBJECT *file)
{
    irp->stack.MajorFunction = (unsigned char)major; irp->stack.FileObject = file;
    return dispatch[major](&fake, irp);
}
int main(void)
{
    KVP_CONTROL_DEVICE_LAB control = {0}; FILE_OBJECT file = {0}; IRP irp = {0};
    UCHAR data[16] = {'K','V','Q','1',1,0,0,0};
    assert(KvpControlRegisterLab(NULL, &control) == NDIS_STATUS_INVALID_DATA);
    assert(KvpControlRegisterLab(&fake, &control) == NDIS_STATUS_SUCCESS);
    assert(KvpControlRegisterLab(&fake, &control) == NDIS_STATUS_INVALID_DATA);
    assert(issue(&irp, IRP_MJ_CREATE, &file) == STATUS_SUCCESS && control.handles.active == 1);
    memset(&irp, 0, sizeof(irp)); irp.AssociatedIrp.SystemBuffer = data;
    irp.stack.Parameters.DeviceIoControl.IoControlCode = KVP_IOCTL_CAPS_LAB;
    irp.stack.Parameters.DeviceIoControl.InputBufferLength = 8;
    irp.stack.Parameters.DeviceIoControl.OutputBufferLength = 16;
    assert(issue(&irp, IRP_MJ_DEVICE_CONTROL, &file) == STATUS_SUCCESS && irp.IoStatus.Information == 16 && memcmp(data,"KVC1",4)==0);
    assert(issue(&irp, IRP_MJ_DEVICE_CONTROL, &file) == STATUS_INVALID_PARAMETER && irp.IoStatus.Information == 0);
    memcpy(data,"KVQ1\1\0\0\0",8); irp.stack.Parameters.DeviceIoControl.OutputBufferLength = 15;
    assert(issue(&irp, IRP_MJ_DEVICE_CONTROL, &file) == STATUS_BUFFER_TOO_SMALL);
    irp.stack.Parameters.DeviceIoControl.IoControlCode = KVP_IOCTL_TX_PULL_LAB;
    assert(issue(&irp, IRP_MJ_DEVICE_CONTROL, &file) == STATUS_ACCESS_DENIED);
    irp.stack.Parameters.DeviceIoControl.IoControlCode = KVP_IOCTL_RX_PUSH_LAB;
    assert(issue(&irp, IRP_MJ_DEVICE_CONTROL, &file) == STATUS_ACCESS_DENIED);
    irp.stack.Parameters.DeviceIoControl.IoControlCode = 0;
    assert(issue(&irp, IRP_MJ_DEVICE_CONTROL, &file) == STATUS_INVALID_DEVICE_REQUEST);
    assert(issue(&irp, IRP_MJ_CLEANUP, &file) == STATUS_SUCCESS);
    assert(issue(&irp, IRP_MJ_CLOSE, &file) == STATUS_SUCCESS && control.handles.active == 0);
    KvpControlDeregisterLab(&control); KvpControlDeregisterLab(&control);
    assert(registrations == 1 && deregistrations == 1);
    puts("OK: diagnostic dispatch with simplified stubs; no WDK or concurrency proof");
    return 0;
}
