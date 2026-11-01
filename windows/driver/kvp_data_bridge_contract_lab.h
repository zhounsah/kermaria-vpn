#ifndef KVP_DATA_BRIDGE_CONTRACT_LAB_H
#define KVP_DATA_BRIDGE_CONTRACT_LAB_H
#include "kvp_file_binding_lab.h"

/* Resolver is fixed kernel code, never a user-provided address. */
struct _KVP_DATA_GATE_LAB;
typedef struct _KVP_DATA_GATE_LAB *(*KVP_DATA_GATE_RESOLVER_LAB)(PVOID adapter);
NDIS_STATUS KvpDataBridgeRequestLab(KVP_FILE_BINDING_LAB *file,
    KVP_DATA_GATE_RESOLVER_LAB resolver, UCHAR expected_operation,
    const UCHAR *input, ULONG input_length, UCHAR *output,
    ULONG output_capacity, ULONG *output_length, int *pause_ready);
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
/* Owner validates adapter identity. Entry has a short PnP reference; caller
 * retains the exclusive claim and drains session effects before this call. */
NDIS_STATUS KvpAdapterCandidatePurge(KVP_INSTANCE_ENTRY_LAB *entry);
#endif
#endif
