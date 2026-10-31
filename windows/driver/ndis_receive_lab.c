/* LAB_ONLY: prototype, not wired to a callback or IPC. No admission quota yet. */
#include "ndis_receive_lab.h"
#define KVP_RX_TAG 'rPvK'

NDIS_STATUS KvpRxIndicateCopy(NDIS_HANDLE adapter, NDIS_HANDLE nbl_pool,
                              const UCHAR *frame, ULONG length)
{
    UCHAR *copy;
    PMDL mdl;
    PNET_BUFFER_LIST nbl;
    ULONG flags = NDIS_RECEIVE_FLAGS_RESOURCES;
    if (adapter == NULL || nbl_pool == NULL || frame == NULL) return NDIS_STATUS_INVALID_DATA;
    if (length < 60 || length > 1518) return NDIS_STATUS_INVALID_LENGTH;
    if (KeGetCurrentIrql() > DISPATCH_LEVEL) return NDIS_STATUS_INVALID_DATA;
    copy = (UCHAR *)ExAllocatePool2(POOL_FLAG_NON_PAGED, length, KVP_RX_TAG);
    if (copy == NULL) return NDIS_STATUS_RESOURCES;
    NdisMoveMemory(copy, frame, length);
    mdl = IoAllocateMdl(copy, length, FALSE, FALSE, NULL);
    if (mdl == NULL) {
        NdisZeroMemory(copy, length); ExFreePoolWithTag(copy, KVP_RX_TAG); return NDIS_STATUS_RESOURCES;
    }
    MmBuildMdlForNonPagedPool(mdl);
    nbl = NdisAllocateNetBufferAndNetBufferList(nbl_pool, 0, 0, mdl, 0, length);
    if (nbl == NULL) {
        IoFreeMdl(mdl); NdisZeroMemory(copy, length); ExFreePoolWithTag(copy, KVP_RX_TAG); return NDIS_STATUS_RESOURCES;
    }
    if (KeGetCurrentIrql() == DISPATCH_LEVEL) flags |= NDIS_RECEIVE_FLAGS_DISPATCH_LEVEL;
    NdisMIndicateReceiveNetBufferLists(adapter, nbl, NDIS_DEFAULT_PORT_NUMBER, 1, flags);
    NdisFreeNetBufferList(nbl);
    IoFreeMdl(mdl);
    NdisZeroMemory(copy, length);
    ExFreePoolWithTag(copy, KVP_RX_TAG);
    return NDIS_STATUS_SUCCESS;
}
