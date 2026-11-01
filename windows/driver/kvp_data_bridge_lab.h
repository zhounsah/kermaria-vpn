#ifndef KVP_DATA_BRIDGE_LAB_H
#define KVP_DATA_BRIDGE_LAB_H
#include "kvp_data_bridge_contract_lab.h"
#include "kvp_data_gate_lab.h"

/* LAB_ONLY composition. The control dispatcher calls it with a resolver that
 * ALWAYS returns NULL: no gate or data effect is reachable. A future resolver
 * must be fixed kernel code, never an input pointer, and return a gate kept
 * alive by the acquired instance reference. Gate authorization remains closed
 * until session/org policy, revocation and storage provenance are verified. */
/* expected_operation is selected by the IOCTL code (not KVK1 input). Buffers
 * must be trusted, stable nonpaged SYSTEM_BUFFER storage; input and output may
 * alias (METHOD_BUFFERED). Caller authenticates the requestor on every call,
 * owns a FILE_OBJECT dispatch reference and retains its storage throughout.
 * If pause_ready becomes 1 the caller owns exactly one pending lifecycle pause
 * completion. The caller must independently keep the corresponding adapter
 * alive until completion; this function releases its own reference before
 * returning. The necessary NDIS completion/lifetime protocol is unproven. The
 * live control caller must remain fail-closed until this protocol is resolved. */
#endif
