/* LAB_ONLY. Diagnostic non sensible accessible à LocalSystem ; aucune
 * autorisation de service, association d'instance ou donnée de trame. */
#include "kvp_control_device_lab.h"
#include <wdmsec.h>
static DRIVER_DISPATCH KvpControlDispatch;
static PDRIVER_DISPATCH g_dispatch[IRP_MJ_MAXIMUM_FUNCTION + 1];
static KVP_CONTROL_DEVICE_LAB *g_control;

_Use_decl_annotations_
static NTSTATUS KvpControlDispatch(PDEVICE_OBJECT device, PIRP irp)
{
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(irp);
    NTSTATUS status = STATUS_ACCESS_DENIED;
    ULONG_PTR written = 0;
    UNREFERENCED_PARAMETER(device);
    if (stack->MajorFunction == IRP_MJ_CREATE) {
        if (stack->FileObject != NULL && stack->FileObject->FileName.Length == 0 &&
            ExAcquireRundownProtection(&g_control->handles)) {
            stack->FileObject->FsContext = g_control;
            status = STATUS_SUCCESS;
        }
    } else if (stack->MajorFunction == IRP_MJ_CLOSE) {
        if (stack->FileObject != NULL && stack->FileObject->FsContext == g_control) {
            stack->FileObject->FsContext = NULL;
            ExReleaseRundownProtection(&g_control->handles);
        }
        status = STATUS_SUCCESS;
    } else if (stack->MajorFunction == IRP_MJ_CLEANUP) {
        status = STATUS_SUCCESS;
    } else if (stack->MajorFunction == IRP_MJ_DEVICE_CONTROL) {
        ULONG code = stack->Parameters.DeviceIoControl.IoControlCode;
        status = STATUS_INVALID_DEVICE_REQUEST;
        if (code == KVP_IOCTL_TX_PULL_LAB || code == KVP_IOCTL_RX_PUSH_LAB) {
            status = STATUS_ACCESS_DENIED;
        } else if (code == KVP_IOCTL_CAPS_LAB) {
            static const UCHAR request[8] = {'K','V','Q','1',1,0,0,0};
            static const UCHAR response[16] = {'K','V','C','1',1,0,0,0,0,0,0,0,0,0,0,0};
            if (stack->Parameters.DeviceIoControl.InputBufferLength != sizeof(request) ||
                irp->AssociatedIrp.SystemBuffer == NULL ||
                RtlCompareMemory(irp->AssociatedIrp.SystemBuffer, request, sizeof(request)) != sizeof(request)) {
                status = STATUS_INVALID_PARAMETER;
            } else if (stack->Parameters.DeviceIoControl.OutputBufferLength < sizeof(response)) {
                status = STATUS_BUFFER_TOO_SMALL;
            } else {
                RtlCopyMemory(irp->AssociatedIrp.SystemBuffer, response, sizeof(response));
                written = sizeof(response);
                status = STATUS_SUCCESS;
            }
        }
    }
    irp->IoStatus.Status = status;
    irp->IoStatus.Information = written;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return status;
}
NDIS_STATUS KvpControlRegisterLab(NDIS_HANDLE driver, KVP_CONTROL_DEVICE_LAB *control)
{
    NDIS_DEVICE_OBJECT_ATTRIBUTES attributes;
    NDIS_STRING device_name = RTL_CONSTANT_STRING(L"\\Device\\KermariaVpnLabControl");
    NDIS_STRING symbolic_name = RTL_CONSTANT_STRING(L"\\DosDevices\\KermariaVpnLabControl");
    UNICODE_STRING sddl = RTL_CONSTANT_STRING(SDDL_DEVOBJ_SYS_ALL);
    PDEVICE_OBJECT object = NULL;
    NDIS_HANDLE registration = NULL;
    NDIS_STATUS status;

    if (driver == NULL || control == NULL || control->registration != NULL || g_control != NULL)
        return NDIS_STATUS_INVALID_DATA;
    ExInitializeRundownProtection(&control->handles);
    g_control = control;
    NdisZeroMemory(g_dispatch, sizeof(g_dispatch));
    g_dispatch[IRP_MJ_CREATE] = KvpControlDispatch;
    g_dispatch[IRP_MJ_CLOSE] = KvpControlDispatch;
    g_dispatch[IRP_MJ_CLEANUP] = KvpControlDispatch;
    g_dispatch[IRP_MJ_DEVICE_CONTROL] = KvpControlDispatch;
    NdisZeroMemory(&attributes, sizeof(attributes));
    attributes.Header.Type = NDIS_OBJECT_TYPE_DEVICE_OBJECT_ATTRIBUTES;
    attributes.Header.Revision = NDIS_DEVICE_OBJECT_ATTRIBUTES_REVISION_1;
    attributes.Header.Size = NDIS_SIZEOF_DEVICE_OBJECT_ATTRIBUTES_REVISION_1;
    attributes.DeviceName = &device_name;
    attributes.SymbolicName = &symbolic_name;
    attributes.MajorFunctions = g_dispatch;
    attributes.DefaultSDDLString = &sddl;
    status = NdisRegisterDeviceEx(driver, &attributes, &object, &registration);
    if (status == NDIS_STATUS_SUCCESS) control->registration = registration;
    else g_control = NULL;
    return status;
}
VOID KvpControlDeregisterLab(KVP_CONTROL_DEVICE_LAB *control)
{
    if (control != NULL && control->registration != NULL) {
        /* Stop admission, keep dispatch and driver alive until CLOSE of every
         * admitted file object. A retained handle can delay unload forever. */
        ExWaitForRundownProtectionRelease(&control->handles);
        NdisDeregisterDeviceEx(control->registration);
        control->registration = NULL;
        g_control = NULL;
    }
}

