#ifndef KVP_DATA_BRIDGE_LAB_H
#define KVP_DATA_BRIDGE_LAB_H
#include "kvp_file_binding_lab.h"
#include "kvp_data_gate_lab.h"

/* LAB_ONLY composition, deliberately has no caller in the driver. The resolver
 * is fixed kernel code, never an input pointer; it returns a gate embedded in
 * the supplied adapter and kept alive by the acquired instance reference.
 * Gate authorization remains permanently disabled until session/org policy,
 * revocation and storage provenance are designed and verified. */
typedef KVP_DATA_GATE_LAB *(*KVP_DATA_GATE_RESOLVER_LAB)(PVOID adapter);
/* expected_operation is selected by the IOCTL code (not KVK1 input). Buffers
 * must be trusted, stable nonpaged SYSTEM_BUFFER storage; input and output may
 * alias (METHOD_BUFFERED). Caller authenticates the requestor on every call,
 * owns a FILE_OBJECT dispatch reference and retains its storage throughout.
 * If pause_ready becomes 1 the caller owns exactly one pending lifecycle pause
 * completion. The caller must independently keep the corresponding adapter
 * alive until completion; this function releases its own reference before
 * returning. The necessary NDIS completion/lifetime protocol is unproven and
 * has no wiring yet. Do not connect this helper to the active driver. */
NDIS_STATUS KvpDataBridgeRequestLab(KVP_FILE_BINDING_LAB *file,
    KVP_DATA_GATE_RESOLVER_LAB resolver, UCHAR expected_operation,
    const UCHAR *input, ULONG input_length, UCHAR *output,
    ULONG output_capacity, ULONG *output_length, int *pause_ready);
#endif
