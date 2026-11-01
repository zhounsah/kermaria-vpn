/* LAB_ONLY: dispatch tests do not emulate a gate or perform NDIS effects. */
#include "../../kvp_data_bridge_contract_lab.h"
#include <assert.h>
NDIS_STATUS KvpDataBridgeRequestLab(KVP_FILE_BINDING_LAB *file,
    KVP_DATA_GATE_RESOLVER_LAB resolver, UCHAR expected_operation,
    const UCHAR *input, ULONG input_length, UCHAR *output,
    ULONG output_capacity, ULONG *output_length, int *pause_ready)
{
    UNREFERENCED_PARAMETER(expected_operation);
    UNREFERENCED_PARAMETER(input_length);
    UNREFERENCED_PARAMETER(output);
    UNREFERENCED_PARAMETER(output_capacity);
    assert(file && resolver && input && output_length && pause_ready);
    assert(resolver((PVOID)file) == NULL);
    *output_length = 0;
    *pause_ready = 0;
    return NDIS_STATUS_NOT_ACCEPTED;
}
