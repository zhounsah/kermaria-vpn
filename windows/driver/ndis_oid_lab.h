#ifndef KVP_NDIS_OID_LAB_H
#define KVP_NDIS_OID_LAB_H
#include "kvp_ndis.h"

/* LAB_ONLY, no RX indication yet. Initialize before publishing adapter. */
#define KVP_MULTICAST_LIMIT 32u
#define KVP_ETHERNET_ADDRESS_LENGTH 6u
typedef struct _KVP_OID_STATE {
    NDIS_SPIN_LOCK lock;
    ULONG packet_filter;
    ULONG lookahead;
    ULONG multicast_count;
    UCHAR multicast[KVP_MULTICAST_LIMIT][KVP_ETHERNET_ADDRESS_LENGTH];
    UCHAR mac[KVP_ETHERNET_ADDRESS_LENGTH];
    ULONG mtu;
    ULONG identity_ready;
    ULONG64 tx_ok;
    ULONG64 tx_service_handoff; /* local dequeue, not successful network TX */
    ULONG64 tx_service_bytes;
    ULONG64 rx_ok;
    NDIS_STATISTICS_INFO statistics;
} KVP_OID_STATE;

VOID KvpOidStateInitialize(KVP_OID_STATE *state);
/* Caller must quiesce requests before destroying. */
VOID KvpOidStateDestroy(KVP_OID_STATE *state);
/* Called once before publishing an adapter; no implicit MAC identity. */
NDIS_STATUS KvpOidConfigureIdentity(KVP_OID_STATE *state, const UCHAR mac[6], ULONG mtu);
/* Static storage owned by this module; NDIS must not modify the list. */
NDIS_OID *KvpOidSupportedList(ULONG *byte_length);
NDIS_STATUS KvpOidSet(KVP_OID_STATE *state, NDIS_OID oid, const VOID *buffer,
                      ULONG length, UINT *read, UINT *needed);
NDIS_STATUS KvpOidQuery(KVP_OID_STATE *state, NDIS_OID oid, VOID *buffer, ULONG capacity,
                        UINT *written, UINT *needed);
/* TX_PULL means local service handoff only: it must not increment OID_GEN_XMIT_OK.
 * That public counter remains zero until a distinct, validated transport
 * completion path can establish actual delivery to the tunnel. */
VOID KvpOidRecordTxServiceHandoff(KVP_OID_STATE *state, ULONG length);
/* Recording network TX success requires a stronger proof than TX_PULL. */
VOID KvpOidRecordTxSuccess(KVP_OID_STATE *state, const UCHAR destination[6], ULONG length);
VOID KvpOidRecordRxSuccess(KVP_OID_STATE *state, const UCHAR destination[6], ULONG length);
VOID KvpOidRecordTxDiscard(KVP_OID_STATE *state);
VOID KvpOidRecordRxDiscard(KVP_OID_STATE *state);
/* Classifies destination only; does not validate or indicate an NDIS receive. */
int KvpOidAcceptDestination(KVP_OID_STATE *state, const UCHAR *destination,
                            const UCHAR *current_mac);
#endif
