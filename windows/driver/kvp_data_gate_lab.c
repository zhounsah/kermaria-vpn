/* LAB_ONLY; no CREATE path may authorize this dormant gate. */
#include "kvp_data_gate_lab.h"

NDIS_STATUS KvpDataGateInitialize(KVP_DATA_GATE_LAB *gate, ULONG64 net_luid,
    const KvpIpcBindingLab *binding, KVP_ADAPTER_RESOURCES *resources,
    NDIS_HANDLE miniport, const UCHAR *mac)
{
    if (KeGetCurrentIrql() > DISPATCH_LEVEL) return NDIS_STATUS_INVALID_DATA;
    if (gate == NULL || net_luid == 0 || binding == NULL || resources == NULL ||
        resources->tx == NULL || resources->rx_nbl_pool == NULL || miniport == NULL || mac == NULL)
        return NDIS_STATUS_INVALID_DATA;
    NdisZeroMemory(gate, sizeof(*gate));
    NdisAllocateSpinLock(&gate->lock);
    NdisMoveMemory(&gate->binding, binding, sizeof(*binding));
    NdisMoveMemory(gate->mac, mac, sizeof(gate->mac));
    gate->net_luid = net_luid;
    gate->resources = resources;
    gate->miniport = miniport;
    /* authorized is zero. No function in this module changes it to one. */
    return NDIS_STATUS_SUCCESS;
}

NDIS_STATUS KvpDataGateClose(KVP_DATA_GATE_LAB *gate)
{
    if (gate == NULL || KeGetCurrentIrql() > DISPATCH_LEVEL) return NDIS_STATUS_INVALID_DATA;
    NdisAcquireSpinLock(&gate->lock);
    if (gate->closed) {
        NDIS_STATUS result = gate->purge_pending ? NDIS_STATUS_NOT_ACCEPTED : NDIS_STATUS_SUCCESS;
        NdisReleaseSpinLock(&gate->lock);
        return result;
    }
    gate->closed = 1;
    gate->purge_pending = 1;
    gate->authorized = 0;
    NdisReleaseSpinLock(&gate->lock);
    /* The queue belongs to the adapter, not this session. Purge queued
     * copies and invalidate in-flight staging; a later admitted session can
     * reuse the still-open queue after external user rundown. Adapter Halt
     * remains responsible for permanent queue closure. */
    KvpNdisQueueClear(gate->resources->tx);
    NdisAcquireSpinLock(&gate->lock);
    gate->purge_pending = 0;
    NdisReleaseSpinLock(&gate->lock);
    return NDIS_STATUS_SUCCESS;
}

ULONG KvpDataGateActive(KVP_DATA_GATE_LAB *gate)
{
    ULONG active;
    if (gate == NULL || KeGetCurrentIrql() > DISPATCH_LEVEL) return ~(ULONG)0;
    NdisAcquireSpinLock(&gate->lock);
    active = gate->active;
    NdisReleaseSpinLock(&gate->lock);
    return active;
}

VOID KvpDataGateDestroy(KVP_DATA_GATE_LAB *gate)
{
    NdisFreeSpinLock(&gate->lock);
    NdisZeroMemory(gate, sizeof(*gate));
}

NDIS_STATUS KvpDataGateRequest(KVP_DATA_GATE_LAB *gate, ULONG64 trusted_luid,
    const UCHAR *input, ULONG input_length, UCHAR *output,
    ULONG output_capacity, ULONG *output_length)
{
    /* Legacy isolated tests only. A real IOCTL dispatcher must use the typed
     * entry point and derive expected_operation from its control code. */
    return KvpDataGateRequestForOperation(gate, trusted_luid, 0, input, input_length,
        output, output_capacity, output_length);
}
NDIS_STATUS KvpDataGateRequestForOperation(KVP_DATA_GATE_LAB *gate, ULONG64 trusted_luid,
    UCHAR expected_operation, const UCHAR *input, ULONG input_length, UCHAR *output,
    ULONG output_capacity, ULONG *output_length)
{
    NDIS_STATUS status;
    KvpIpcRequestLab request;
    if (KeGetCurrentIrql() > DISPATCH_LEVEL || output_length == NULL) return NDIS_STATUS_INVALID_DATA;
    *output_length = 0;
    if (gate == NULL || input == NULL || (expected_operation != 0 &&
        expected_operation != KVP_IPC_TX_PULL && expected_operation != KVP_IPC_RX_PUSH))
        return NDIS_STATUS_INVALID_DATA;
    NdisAcquireSpinLock(&gate->lock);
    if (gate->closed || !gate->authorized || trusted_luid == 0 || trusted_luid != gate->net_luid ||
        gate->active >= KVP_RX_MAX_CONCURRENT) status = NDIS_STATUS_NOT_ACCEPTED;
    else { ++gate->active; status = NDIS_STATUS_SUCCESS; }
    NdisReleaseSpinLock(&gate->lock);
    if (status != NDIS_STATUS_SUCCESS) return status;
    if (!KvpIpcParseLab(input, input_length, &gate->binding, &request) ||
        (expected_operation != 0 && request.operation != expected_operation)) status = NDIS_STATUS_INVALID_DATA;
    else if (request.operation == KVP_IPC_TX_PULL) {
        if (output == NULL) status = NDIS_STATUS_INVALID_DATA;
        else status = KvpNdisQueuePop(gate->resources->tx, output, output_capacity, output_length);
    } else {
        ULONG max_total = 0;
        UINT written = 0, needed = 0;
        /* Never indicate a packet larger than the maximum total size the
         * same miniport reports to bound protocols. This is an NDIS boundary,
         * independent of the transport or the remote switch's validation. */
        status = KvpOidQuery(&gate->resources->oid, OID_GEN_MAXIMUM_TOTAL_SIZE,
                             &max_total, sizeof(max_total), &written, &needed);
        if (status != NDIS_STATUS_SUCCESS || written != sizeof(max_total) || max_total == 0)
            status = NDIS_STATUS_NOT_ACCEPTED;
        else if (request.frame_length > max_total)
            status = NDIS_STATUS_INVALID_LENGTH;
        else if (!KvpOidAcceptDestination(&gate->resources->oid, request.frame, gate->mac))
            status = NDIS_STATUS_NOT_ACCEPTED;
        else {
            /* Copy and synchronous RESOURCES indication; no NBL escapes this call. */
            status = KvpRxIndicateCopy(gate->miniport, gate->resources->rx_nbl_pool,
                request.frame, (ULONG)request.frame_length);
        }
    }
    NdisAcquireSpinLock(&gate->lock);
    --gate->active;
    NdisReleaseSpinLock(&gate->lock);
    return status;
}
