/* LAB_ONLY. Registration remains disconnected from DriverEntry. Data IOCTLs
 * stay closed even for an authenticated service handle. */
#include "kvp_control_device_lab.h"
#include "kvp_service_auth_lab.h"
#include "kvp_caps_lab.h"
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
        status = STATUS_ACCESS_DENIED;
        if (stack->MajorFunction == IRP_MJ_CREATE) {
            /* A successful CREATE grants only the fixed, read-only caps query.
             * Recheck the issuing thread on every IOCTL: a duplicated handle
             * must not inherit service authority. No PnP binding exists yet. */
            if (stack->FileObject != NULL &&
                stack->FileObject->FileName.Length == 0 &&
                stack->FileObject->FsContext == NULL &&
                KvpServiceIrpAllowedLab(irp)) {
                stack->FileObject->FsContext = control;
                status = STATUS_SUCCESS;
            }
        } else if (stack->MajorFunction == IRP_MJ_CLOSE ||
                   stack->MajorFunction == IRP_MJ_CLEANUP) {
            if (stack->FileObject != NULL && stack->FileObject->FsContext == control)
                stack->FileObject->FsContext = NULL;
            status = STATUS_SUCCESS;
        } else if (stack->MajorFunction == IRP_MJ_DEVICE_CONTROL) {
            ULONG code = stack->Parameters.DeviceIoControl.IoControlCode;
            if (code != KVP_IOCTL_CAPS_LAB && code != KVP_IOCTL_TX_PULL_LAB &&
                code != KVP_IOCTL_RX_PUSH_LAB) status = STATUS_INVALID_DEVICE_REQUEST;
            else if (code == KVP_IOCTL_CAPS_LAB && stack->FileObject != NULL &&
                     stack->FileObject->FsContext == control && KvpServiceIrpAllowedLab(irp)) {
                ULONG in_size = stack->Parameters.DeviceIoControl.InputBufferLength;
                ULONG out_size = stack->Parameters.DeviceIoControl.OutputBufferLength;
                if (irp->AssociatedIrp.SystemBuffer != NULL &&
                    KvpCapsLab((const KvpIpcByte *)irp->AssociatedIrp.SystemBuffer, in_size,
                               (KvpIpcByte *)irp->AssociatedIrp.SystemBuffer, out_size)) {
                    status = STATUS_SUCCESS;
                    irp->IoStatus.Information = KVP_CAPS_RESPONSE_SIZE;
                } else status = STATUS_INVALID_PARAMETER;
            }
        }
    }
    if (stack->MajorFunction == IRP_MJ_CLOSE || stack->MajorFunction == IRP_MJ_CLEANUP)
        status = STATUS_SUCCESS;
    irp->IoStatus.Status = status;
    if (status != STATUS_SUCCESS || stack->MajorFunction != IRP_MJ_DEVICE_CONTROL)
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
    UNICODE_STRING sddl = RTL_CONSTANT_STRING(L"D:P(A;;GA;;;SY)");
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

