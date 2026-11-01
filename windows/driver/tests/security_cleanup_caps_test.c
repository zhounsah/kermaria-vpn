/* LAB_ONLY: simulate reentrant CLOSE during completion of a synchronous IRP.
 * This model does not establish the Windows I/O manager's callback ordering. */
#include "../kvp_control_device_lab.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
static PDRIVER_DISPATCH *dispatch;
static DEVICE_OBJECT device;
static FILE_OBJECT file;
static int allocations, frees, trigger_close;
static IRP close_irp;
void *KvpTestAllocate(size_t size) { ++allocations; return calloc(1, size); }
void KvpTestFree(void *p) { ++frees; free(p); }
void KvpTestComplete(PIRP irp)
{
    ++irp->complete;
    if (trigger_close && irp->stack.MajorFunction == IRP_MJ_DEVICE_CONTROL) {
        trigger_close = 0;
        assert(dispatch[IRP_MJ_CLOSE](&device, &close_irp) == STATUS_SUCCESS);
        assert(file.FsContext == NULL && frees == 1);
    }
}
BOOLEAN KvpServiceIrpAllowedLab(PIRP irp) { (void)irp; return TRUE; }
NDIS_STATUS NdisRegisterDeviceEx(NDIS_HANDLE driver, NDIS_DEVICE_OBJECT_ATTRIBUTES *a,
                                 PDEVICE_OBJECT *object, NDIS_HANDLE *handle)
{
    assert(driver && a && object && handle);
    dispatch = a->MajorFunctions; *object = &device; *handle = &device;
    return NDIS_STATUS_SUCCESS;
}
VOID NdisDeregisterDeviceEx(NDIS_HANDLE handle) { assert(handle == &device); }
int main(void)
{
    static KVP_CONTROL_DEVICE_LAB control;
    IRP create_irp = {0}, caps_irp = {0};
    UCHAR buffer[16] = {'K','V','Q','1',1,0,0,0};
    assert(KvpControlRegisterLab(&device, &control) == NDIS_STATUS_SUCCESS);
    create_irp.stack.MajorFunction = IRP_MJ_CREATE;
    create_irp.stack.FileObject = &file;
    assert(dispatch[IRP_MJ_CREATE](&device, &create_irp) == STATUS_SUCCESS);
    close_irp.stack.MajorFunction = IRP_MJ_CLOSE;
    close_irp.stack.FileObject = &file;
    caps_irp.stack.MajorFunction = IRP_MJ_DEVICE_CONTROL;
    caps_irp.stack.FileObject = &file;
    caps_irp.stack.Parameters.DeviceIoControl.IoControlCode = KVP_IOCTL_CAPS_LAB;
    caps_irp.stack.Parameters.DeviceIoControl.InputBufferLength = 8;
    caps_irp.stack.Parameters.DeviceIoControl.OutputBufferLength = sizeof(buffer);
    caps_irp.AssociatedIrp.SystemBuffer = buffer;
    trigger_close = 1;
    assert(dispatch[IRP_MJ_DEVICE_CONTROL](&device, &caps_irp) == STATUS_SUCCESS);
    assert(close_irp.complete == 1 && caps_irp.complete == 1);
    assert(caps_irp.IoStatus.Information == 16 && allocations == 1 && frees == 1);
    assert(memcmp(buffer, "KVC1\1\0\0\0\0\0\0\0\0\0\0", 16) == 0);
    KvpControlDeregisterLab(&control);
    puts("LAB_ONLY: reentrant CLOSE during completion frees context with no subsequent access");
    return 0;
}
