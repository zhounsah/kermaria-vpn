#ifndef KVP_DATA_STATUS_LAB_H
#define KVP_DATA_STATUS_LAB_H
#include "kvp_ndis.h"
#include "kvp_ipc_contract_lab.h"

/* LAB_ONLY: result mapping for a future synchronous IOCTL dispatcher.
 * Not wired to dispatch; the actual gate still has no session activation.
 * The dispatcher must produce these outcomes from trusted state, not KVK1. */
typedef enum _KVP_DATA_OUTCOME_LAB {
    KVP_DATA_TX_FRAME,
    KVP_DATA_TX_EMPTY,
    KVP_DATA_TX_SHORT,
    KVP_DATA_RX_INDICATED,
    KVP_DATA_RX_FILTERED,
    KVP_DATA_DENIED,
    KVP_DATA_PAUSED,
    KVP_DATA_BAD_REQUEST,
    KVP_DATA_NO_RESOURCES,
    KVP_DATA_CANCELLED_BEFORE_EFFECT,
    KVP_DATA_INTERNAL_FAILURE
} KVP_DATA_OUTCOME_LAB;
/* Information is a count of initialized output bytes, never a required size.
 * TX_FRAME requires 60..1518 bytes; all other outcomes require bytes == 0.
 * Invalid or inconsistent outcomes fail closed. No result returns PENDING. */
NTSTATUS KvpDataIoctlStatusLab(UCHAR operation, KVP_DATA_OUTCOME_LAB outcome,
    ULONG bytes, ULONG_PTR *information);
#endif
