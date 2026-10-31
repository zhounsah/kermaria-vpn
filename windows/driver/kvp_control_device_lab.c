/* LAB_ONLY. Admission fermée : SID de service non vérifié ni provisionné.
 * Le code des capacités est réservé, sans endpoint accessible. */
#include "kvp_control_device_lab.h"
#include <wdmsec.h>
static DRIVER_DISPATCH KvpControlDispatch;
static PDRIVER_DISPATCH g_dispatch[IRP_MJ_MAXIMUM_FUNCTION + 1];
/* Static control storage must survive until the driver's actual unload. */
static KVP_CONTROL_DEVICE_LAB *g_control;

_Use_decl_annotations_
static NTSTATUS KvpControlDispatch(PDEVICE_OBJECT device, PIRP irp)
{
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(irp);
    KVP_CONTROL_DEVICE_LAB *control = g_control;
    BOOLEAN admitted = ExAcquireRundownProtection(&control->dispatches);
    NTSTATUS status = STATUS_DELETE_PENDING;
    UNREFERENCED_PARAMETER(device);
    if (admitted) {
        /* No authenticated service token and no per-file binding exist yet.
         * Even a direct kernel-mode IRP cannot turn on an IOCTL. */
        status = STATUS_ACCESS_DENIED;
        if (stack->MajorFunction == IRP_MJ_CLOSE || stack->MajorFunction == IRP_MJ_CLEANUP)
            status = STATUS_SUCCESS;
        else if (stack->MajorFunction == IRP_MJ_DEVICE_CONTROL &&
                 stack->Parameters.DeviceIoControl.IoControlCode != KVP_IOCTL_CAPS_LAB &&
                 stack->Parameters.DeviceIoControl.IoControlCode != KVP_IOCTL_TX_PULL_LAB &&
                 stack->Parameters.DeviceIoControl.IoControlCode != KVP_IOCTL_RX_PUSH_LAB)
            status = STATUS_INVALID_DEVICE_REQUEST;
    }
    if (stack->MajorFunction == IRP_MJ_CLOSE || stack->MajorFunction == IRP_MJ_CLEANUP)
        status = STATUS_SUCCESS;
    irp->IoStatus.Status = status;
    irp->IoStatus.Information = 0;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    /* Last access to control; the code after release still has to return. */
    if (admitted) ExReleaseRundownProtection(&control->dispatches);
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
    if (driver == NULL || control == NULL || g_control != NULL)
        return NDIS_STATUS_INVALID_DATA;
    ExInitializeRundownProtection(&control->dispatches);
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
    /* On failure, retain static control and never attempt re-registration. */
    return status;
}
VOID KvpControlDeregisterLab(KVP_CONTROL_DEVICE_LAB *control)
{
    if (control != NULL && control == g_control && control->registration != NULL) {
        /* Stops new protected dispatch work and waits for admitted work to
         * complete. Storage remains valid until driver unload even after this. */
        ExWaitForRundownProtectionRelease(&control->dispatches);
        NdisDeregisterDeviceEx(control->registration);
        control->registration = NULL;
    }
}

