/* LAB_ONLY: no callback, queue, cancellation or authorization implementation. */
#include "kvp_data_status_lab.h"
NTSTATUS KvpDataIoctlStatusLab(UCHAR operation, KVP_DATA_OUTCOME_LAB outcome,
    ULONG bytes, ULONG_PTR *information)
{
    if (!information) return STATUS_INVALID_PARAMETER;
    *information = 0;
    if (operation != KVP_IPC_TX_PULL && operation != KVP_IPC_RX_PUSH)
        return STATUS_INVALID_PARAMETER;
    if (outcome == KVP_DATA_TX_FRAME) {
        if (operation != KVP_IPC_TX_PULL || bytes < KVP_IPC_MIN_FRAME || bytes > KVP_IPC_MAX_FRAME)
            return STATUS_INTERNAL_ERROR;
        *information = bytes;
        return STATUS_SUCCESS;
    }
    if (bytes != 0) return STATUS_INTERNAL_ERROR;
    switch (outcome) {
    case KVP_DATA_TX_EMPTY:
        return operation == KVP_IPC_TX_PULL ? STATUS_SUCCESS : STATUS_INTERNAL_ERROR;
    case KVP_DATA_TX_SHORT:
        return operation == KVP_IPC_TX_PULL ? STATUS_BUFFER_TOO_SMALL : STATUS_INTERNAL_ERROR;
    case KVP_DATA_RX_INDICATED:
        return operation == KVP_IPC_RX_PUSH ? STATUS_SUCCESS : STATUS_INTERNAL_ERROR;
    case KVP_DATA_RX_FILTERED:
        return operation == KVP_IPC_RX_PUSH ? STATUS_ACCESS_DENIED : STATUS_INTERNAL_ERROR;
    case KVP_DATA_DENIED: return STATUS_ACCESS_DENIED;
    case KVP_DATA_PAUSED: return STATUS_DEVICE_NOT_READY;
    case KVP_DATA_BAD_REQUEST: return STATUS_INVALID_PARAMETER;
    case KVP_DATA_NO_RESOURCES: return STATUS_INSUFFICIENT_RESOURCES;
    case KVP_DATA_CANCELLED_BEFORE_EFFECT: return STATUS_CANCELLED;
    case KVP_DATA_INTERNAL_FAILURE: return STATUS_INTERNAL_ERROR;
    default: return STATUS_INTERNAL_ERROR;
    }
}
