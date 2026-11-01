#ifndef KVP_DATA_GATE_LAB_H
#define KVP_DATA_GATE_LAB_H
#include "kvp_ipc_contract_lab.h"
#include "ndis_resources_lab.h"
#include "ndis_receive_lab.h"

/* LAB_ONLY, not wired. The owner holds the real PnP adapter reference before
 * entering ANY function, until every possible entrant is quiesced. A file
 * handle supplied by user mode is never such a reference. */
typedef struct _KVP_DATA_GATE_LAB {
    NDIS_SPIN_LOCK lock;
    KvpIpcBindingLab binding;
    ULONG64 net_luid;
    KVP_ADAPTER_RESOURCES *resources;
    NDIS_HANDLE miniport;
    UCHAR mac[6];
    ULONG active;
    int closed;
    int purge_pending;
    int authorized; /* initialized to zero; this module has NO activation API */
} KVP_DATA_GATE_LAB;

NDIS_STATUS KvpDataGateInitialize(KVP_DATA_GATE_LAB *gate, ULONG64 net_luid,
    const KvpIpcBindingLab *binding, KVP_ADAPTER_RESOURCES *resources,
    NDIS_HANDLE miniport, const UCHAR *mac);
/* Permanently denies this session, purges the shared adapter TX queue and
 * invalidates its in-flight staging without permanently closing that queue.
 * A previously admitted operation can finish after return. Caller must stop
 * publication, drain admitted users and prevent sends until the next session
 * has been separately admitted; Halt must close the adapter queue. A second
 * call while the first purge is running returns NOT_ACCEPTED; after it ends,
 * repeated calls succeed without touching the shared queue. The owner must
 * not start a new session merely because another close call was attempted. */
NDIS_STATUS KvpDataGateClose(KVP_DATA_GATE_LAB *gate);
/* Returns ~(ULONG)0 for invalid arguments or IRQL. */
ULONG KvpDataGateActive(KVP_DATA_GATE_LAB *gate);
/* Only after Close, external rundown, and Active == 0; never concurrently. */
VOID KvpDataGateDestroy(KVP_DATA_GATE_LAB *gate);
/* Trusted identity is taken from the file/adapter context, never the IOCTL.
 * Input, output and output_length are trusted, stable nonpaged kernel storage
 * for the entire call. Never pass a raw user address, including output_length.
 * Output receives a raw TX frame; no partial completion or deferred IRP.
 * Both operations return synchronously at <= DISPATCH_LEVEL. */
NDIS_STATUS KvpDataGateRequest(KVP_DATA_GATE_LAB *gate, ULONG64 trusted_luid,
    const UCHAR *input, ULONG input_length, UCHAR *output,
    ULONG output_capacity, ULONG *output_length);
/* Typed entry point for an IOCTL adapter: opcode must match the IOCTL chosen
 * by the dispatcher. This check precedes any queue or NDIS side effect. */
NDIS_STATUS KvpDataGateRequestForOperation(KVP_DATA_GATE_LAB *gate, ULONG64 trusted_luid,
    UCHAR expected_operation, const UCHAR *input, ULONG input_length, UCHAR *output,
    ULONG output_capacity, ULONG *output_length);
#endif
