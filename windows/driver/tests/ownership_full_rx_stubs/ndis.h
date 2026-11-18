#ifndef KVP_FULL_RX_STUB_NDIS_H
#define KVP_FULL_RX_STUB_NDIS_H
#include "../control_stubs/ndis.h"
typedef void NDIS_IO_WORKITEM_FUNCTION(PVOID, NDIS_HANDLE);
NDIS_HANDLE NdisAllocateIoWorkItem(NDIS_HANDLE handle);
void NdisFreeIoWorkItem(NDIS_HANDLE item);
void NdisQueueIoWorkItem(NDIS_HANDLE item, NDIS_IO_WORKITEM_FUNCTION *routine, PVOID context);
#endif
