/*
 * LAB_ONLY: NDIS lifecycle scaffold. No adapter can start: initialization
 * deliberately fails until the NDIS attributes, IPC and queues are complete.
 * Not built, installed, signed or validated. No production use.
 */
#include <ndis.h>
#include "ndis_resources_lab.h"
#include "ndis_send_lab.h"

#define KVP_ADAPTER_TAG 'aPvK'

DRIVER_INITIALIZE DriverEntry;
MINIPORT_INITIALIZE KvpInitialize;
MINIPORT_HALT KvpHalt;
MINIPORT_UNLOAD KvpUnload;
MINIPORT_PAUSE KvpPause;
MINIPORT_RESTART KvpRestart;
MINIPORT_OID_REQUEST KvpOidRequest;
MINIPORT_SEND_NET_BUFFER_LISTS KvpSend;
MINIPORT_RETURN_NET_BUFFER_LISTS KvpReturn;
MINIPORT_CANCEL_SEND KvpCancelSend;
MINIPORT_CANCEL_OID_REQUEST KvpCancelOidRequest;
MINIPORT_DEVICE_PNP_EVENT_NOTIFY KvpDevicePnpEvent;
MINIPORT_SHUTDOWN KvpShutdown;

static NDIS_HANDLE g_driver_handle;

typedef struct _KVP_ADAPTER_CONTEXT {
    NDIS_HANDLE miniport_handle;
    KVP_ADAPTER_RESOURCES resources;
} KVP_ADAPTER_CONTEXT;

_Use_decl_annotations_
NTSTATUS DriverEntry(PDRIVER_OBJECT driver, PUNICODE_STRING registry_path)
{
    NDIS_MINIPORT_DRIVER_CHARACTERISTICS characteristics;
    NdisZeroMemory(&characteristics, sizeof(characteristics));
    characteristics.Header.Type = NDIS_OBJECT_TYPE_MINIPORT_DRIVER_CHARACTERISTICS;
    characteristics.Header.Revision = NDIS_MINIPORT_DRIVER_CHARACTERISTICS_REVISION_1;
    characteristics.Header.Size = NDIS_SIZEOF_MINIPORT_DRIVER_CHARACTERISTICS_REVISION_1;
    characteristics.MajorNdisVersion = 6;
    characteristics.MinorNdisVersion = 0;
    characteristics.MajorDriverVersion = 0;
    characteristics.MinorDriverVersion = 1;
    characteristics.InitializeHandlerEx = KvpInitialize;
    characteristics.HaltHandlerEx = KvpHalt;
    characteristics.UnloadHandler = KvpUnload;
    characteristics.PauseHandler = KvpPause;
    characteristics.RestartHandler = KvpRestart;
    characteristics.OidRequestHandler = KvpOidRequest;
    characteristics.SendNetBufferListsHandler = KvpSend;
    characteristics.ReturnNetBufferListsHandler = KvpReturn;
    characteristics.CancelSendHandler = KvpCancelSend;
    characteristics.CancelOidRequestHandler = KvpCancelOidRequest;
    characteristics.DevicePnPEventNotifyHandler = KvpDevicePnpEvent;
    characteristics.ShutdownHandlerEx = KvpShutdown;
    return NdisMRegisterMiniportDriver(driver, registry_path, NULL,
                                      &characteristics, &g_driver_handle);
}

_Use_decl_annotations_
NDIS_STATUS KvpInitialize(NDIS_HANDLE handle, NDIS_HANDLE driver_context,
                          PNDIS_MINIPORT_INIT_PARAMETERS parameters)
{
    KVP_ADAPTER_CONTEXT *adapter;
    NDIS_STATUS status;
    UNREFERENCED_PARAMETER(driver_context);
    UNREFERENCED_PARAMETER(parameters);
    adapter = (KVP_ADAPTER_CONTEXT *)ExAllocatePool2(POOL_FLAG_NON_PAGED,
                                                    sizeof(*adapter), KVP_ADAPTER_TAG);
    if (adapter == NULL) return NDIS_STATUS_RESOURCES;
    NdisZeroMemory(adapter, sizeof(*adapter));
    adapter->miniport_handle = handle;
    status = KvpResourcesInitialize(&adapter->resources);
    if (status == NDIS_STATUS_SUCCESS) KvpResourcesDestroy(&adapter->resources);
    ExFreePoolWithTag(adapter, KVP_ADAPTER_TAG);
    if (status != NDIS_STATUS_SUCCESS) return status;
    /* Mandatory attributes, MAC identity and datapath are still missing. */
    return NDIS_STATUS_FAILURE;
}

_Use_decl_annotations_
VOID KvpHalt(NDIS_HANDLE context, NDIS_HALT_ACTION action)
{
    UNREFERENCED_PARAMETER(context);
    UNREFERENCED_PARAMETER(action);
}

_Use_decl_annotations_
VOID KvpUnload(PDRIVER_OBJECT driver)
{
    UNREFERENCED_PARAMETER(driver);
    NdisMDeregisterMiniportDriver(g_driver_handle);
}

_Use_decl_annotations_
NDIS_STATUS KvpPause(NDIS_HANDLE context, PNDIS_MINIPORT_PAUSE_PARAMETERS parameters)
{
    UNREFERENCED_PARAMETER(context);
    UNREFERENCED_PARAMETER(parameters);
    return NDIS_STATUS_SUCCESS;
}

_Use_decl_annotations_
NDIS_STATUS KvpRestart(NDIS_HANDLE context, PNDIS_MINIPORT_RESTART_PARAMETERS parameters)
{
    UNREFERENCED_PARAMETER(context);
    UNREFERENCED_PARAMETER(parameters);
    return NDIS_STATUS_FAILURE;
}

_Use_decl_annotations_
NDIS_STATUS KvpOidRequest(NDIS_HANDLE context, PNDIS_OID_REQUEST request)
{
    KVP_ADAPTER_CONTEXT *adapter = (KVP_ADAPTER_CONTEXT *)context;
    if (adapter == NULL || request == NULL) return NDIS_STATUS_INVALID_DATA;
    if (request->RequestType == NdisRequestSetInformation) {
        return KvpOidSet(&adapter->resources.oid, request->DATA.SET_INFORMATION.Oid,
                         request->DATA.SET_INFORMATION.InformationBuffer,
                         request->DATA.SET_INFORMATION.InformationBufferLength,
                         &request->DATA.SET_INFORMATION.BytesRead,
                         &request->DATA.SET_INFORMATION.BytesNeeded);
    }
    if (request->RequestType == NdisRequestQueryInformation) {
        return KvpOidQuery(request->DATA.QUERY_INFORMATION.Oid,
                           request->DATA.QUERY_INFORMATION.InformationBuffer,
                           request->DATA.QUERY_INFORMATION.InformationBufferLength,
                           &request->DATA.QUERY_INFORMATION.BytesWritten,
                           &request->DATA.QUERY_INFORMATION.BytesNeeded);
    }
    return NDIS_STATUS_NOT_SUPPORTED;
}

_Use_decl_annotations_
VOID KvpSend(NDIS_HANDLE context, PNET_BUFFER_LIST lists, NDIS_PORT_NUMBER port, ULONG flags)
{
    KVP_ADAPTER_CONTEXT *adapter = (KVP_ADAPTER_CONTEXT *)context;
    PNET_BUFFER_LIST entry;
    ULONG complete_flags = 0;
    UNREFERENCED_PARAMETER(port);
    /* No IPC consumer or transport binding exists: always report paused. */
    for (entry = lists; entry != NULL; entry = NET_BUFFER_LIST_NEXT_NBL(entry)) {
        NET_BUFFER_LIST_STATUS(entry) = KvpNdisEnqueueSingleNbl(adapter->resources.tx, entry, 0);
    }
    if ((flags & NDIS_SEND_FLAGS_DISPATCH_LEVEL) != 0)
        complete_flags |= NDIS_SEND_COMPLETE_FLAGS_DISPATCH_LEVEL;
    NdisMSendNetBufferListsComplete(adapter->miniport_handle, lists, complete_flags);
}

_Use_decl_annotations_
VOID KvpReturn(NDIS_HANDLE context, PNET_BUFFER_LIST lists, ULONG flags)
{
    /* Unreachable: this scaffold never indicates receive buffers to NDIS. */
    UNREFERENCED_PARAMETER(context);
    UNREFERENCED_PARAMETER(lists);
    UNREFERENCED_PARAMETER(flags);
}

_Use_decl_annotations_
VOID KvpCancelSend(NDIS_HANDLE context, PVOID cancel_id)
{
    UNREFERENCED_PARAMETER(context);
    UNREFERENCED_PARAMETER(cancel_id);
}

_Use_decl_annotations_
VOID KvpCancelOidRequest(NDIS_HANDLE context, PVOID request_id)
{
    /* No OID request is ever pended by this scaffold. */
    UNREFERENCED_PARAMETER(context);
    UNREFERENCED_PARAMETER(request_id);
}

_Use_decl_annotations_
VOID KvpDevicePnpEvent(NDIS_HANDLE context, PNET_DEVICE_PNP_EVENT event)
{
    UNREFERENCED_PARAMETER(context);
    UNREFERENCED_PARAMETER(event);
}

_Use_decl_annotations_
VOID KvpShutdown(NDIS_HANDLE context, NDIS_SHUTDOWN_ACTION action)
{
    UNREFERENCED_PARAMETER(context);
    UNREFERENCED_PARAMETER(action);
}
