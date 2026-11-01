#ifndef KVP_SECURITY_WORKER_STUB_NDIS_H
#define KVP_SECURITY_WORKER_STUB_NDIS_H
#include "../ownership_lease_stubs/ndis.h"
#define _Use_decl_annotations_
typedef void NDIS_IO_WORKITEM_FUNCTION(PVOID, NDIS_HANDLE);
NDIS_HANDLE NdisAllocateIoWorkItem(NDIS_HANDLE handle);
void NdisFreeIoWorkItem(NDIS_HANDLE item);
void NdisQueueIoWorkItem(NDIS_HANDLE item, NDIS_IO_WORKITEM_FUNCTION *routine, PVOID context);
#endif
