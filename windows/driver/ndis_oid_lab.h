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
} KVP_OID_STATE;

VOID KvpOidStateInitialize(KVP_OID_STATE *state);
/* Caller must quiesce requests before destroying. */
VOID KvpOidStateDestroy(KVP_OID_STATE *state);
NDIS_STATUS KvpOidSet(KVP_OID_STATE *state, NDIS_OID oid, const VOID *buffer,
                      ULONG length, ULONG *read, ULONG *needed);
NDIS_STATUS KvpOidQuery(NDIS_OID oid, VOID *buffer, ULONG capacity,
                        ULONG *written, ULONG *needed);
/* Classifies destination only; does not validate or indicate an NDIS receive. */
int KvpOidAcceptDestination(KVP_OID_STATE *state, const UCHAR *destination,
                            const UCHAR *current_mac);
#endif
