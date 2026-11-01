/* LAB_ONLY: temporary PnP reference around an isolated data-gate operation. */
#include "kvp_data_bridge_lab.h"
NDIS_STATUS KvpDataBridgeRequestLab(KVP_FILE_BINDING_LAB *file,
    KVP_DATA_GATE_RESOLVER_LAB resolver, UCHAR expected_operation,
    const UCHAR *input, ULONG input_length, UCHAR *output,
    ULONG output_capacity, ULONG *output_length, int *pause_ready)
{
    KVP_INSTANCE_ENTRY_LAB *entry;
    KVP_DATA_GATE_LAB *gate;
    NDIS_STATUS status;
    ULONG i;
    int instance_matches = 1;
    if (KeGetCurrentIrql() > DISPATCH_LEVEL || !output_length || !pause_ready)
        return NDIS_STATUS_INVALID_DATA;
    *output_length = 0; *pause_ready = 0;
    if (!file || !resolver || !input || (expected_operation != KVP_IPC_TX_PULL &&
        expected_operation != KVP_IPC_RX_PUSH)) return NDIS_STATUS_INVALID_DATA;
    entry = KvpFileBindingAcquire(file);
    if (!entry) return NDIS_STATUS_NOT_ACCEPTED;
    gate = resolver(entry->adapter);
    if (gate && entry->has_identity) {
        for (i = 0; i < 16; ++i)
            if (gate->binding.instance[i] != entry->instance_id[i]) instance_matches = 0;
        for (i = 0; i < 6; ++i)
            if (gate->mac[i] != entry->mac[i]) instance_matches = 0;
    } else instance_matches = 0;
    if (!gate || !gate->resources || !instance_matches || gate->net_luid != entry->luid ||
        gate->binding.generation != entry->generation) status = NDIS_STATUS_NOT_ACCEPTED;
    else if (!KvpLifecycleAcquire(&gate->resources->lifecycle)) status = NDIS_STATUS_PAUSED;
    else {
        status = KvpDataGateRequestForOperation(gate, entry->luid, expected_operation,
            input, input_length, output, output_capacity, output_length);
        *pause_ready = KvpLifecycleRelease(&gate->resources->lifecycle);
    }
    KvpFileBindingRelease(file, entry);
    return status;
}
