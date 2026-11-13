/* LAB_ONLY: prototype, not wired to a callback or IPC. */
#include "ndis_receive_lab.h"
#define KVP_RX_TAG 'rPvK'

VOID KvpRxGateInitialize(KVP_RX_GATE *gate)
{
    NdisZeroMemory(gate, sizeof(*gate));
    NdisAllocateSpinLock(&gate->lock);
}

ULONG KvpRxGateClose(KVP_RX_GATE *gate)
{
    ULONG active;
    NdisAcquireSpinLock(&gate->lock);
    gate->closed = 1;
    active = gate->active;
    NdisReleaseSpinLock(&gate->lock);
    return active;
}

VOID KvpRxGateDestroy(KVP_RX_GATE *gate)
{
    /* The caller has already stopped and drained every potential entrant. */
    NdisFreeSpinLock(&gate->lock);
    NdisZeroMemory(gate, sizeof(*gate));
}

NDIS_STATUS KvpRxIndicateBounded(KVP_RX_GATE *gate, NDIS_HANDLE adapter,
    NDIS_HANDLE nbl_pool, const UCHAR *frame, ULONG length)
{
    NDIS_STATUS status;
    if (gate == NULL || KeGetCurrentIrql() > DISPATCH_LEVEL) return NDIS_STATUS_INVALID_DATA;
    NdisAcquireSpinLock(&gate->lock);
    if (gate->closed) status = NDIS_STATUS_PAUSED;
    else if (gate->active >= KVP_RX_MAX_CONCURRENT) status = NDIS_STATUS_RESOURCES;
    else { ++gate->active; status = NDIS_STATUS_SUCCESS; }
    NdisReleaseSpinLock(&gate->lock);
    if (status != NDIS_STATUS_SUCCESS) return status;
    status = KvpRxIndicateCopy(adapter, nbl_pool, frame, length);
    NdisAcquireSpinLock(&gate->lock);
    --gate->active;
    NdisReleaseSpinLock(&gate->lock);
    return status;
}

NDIS_STATUS KvpRxIndicateCopy(NDIS_HANDLE adapter, NDIS_HANDLE nbl_pool,
                              const UCHAR *frame, ULONG length)
{
    UCHAR *copy;
    PMDL mdl;
    PNET_BUFFER_LIST nbl;
    ULONG flags = NDIS_RECEIVE_FLAGS_RESOURCES;
    NDIS_STATUS access_status;
    if (adapter == NULL || nbl_pool == NULL || frame == NULL) return NDIS_STATUS_INVALID_DATA;
    access_status = KvpRxValidateAccessFrameLab(frame, length);
    if (access_status != NDIS_STATUS_SUCCESS) return access_status;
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
    nbl->SourceHandle = adapter;
    /* NDIS must receive the actual IRQL hint when indicating at DISPATCH_LEVEL. */
    if (KeGetCurrentIrql() == DISPATCH_LEVEL) flags |= NDIS_RECEIVE_FLAGS_DISPATCH_LEVEL;
    NdisMIndicateReceiveNetBufferLists(adapter, nbl, NDIS_DEFAULT_PORT_NUMBER, 1, flags);
    NdisFreeNetBufferList(nbl);
    IoFreeMdl(mdl);
    NdisZeroMemory(copy, length);
    ExFreePoolWithTag(copy, KVP_RX_TAG);
    return NDIS_STATUS_SUCCESS;
}
