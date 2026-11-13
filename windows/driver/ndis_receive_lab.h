#ifndef KVP_NDIS_RECEIVE_LAB_H
#define KVP_NDIS_RECEIVE_LAB_H
#include "kvp_ndis.h"
/* Bounded RX work only. An independent adapter reference must be held for
 * every caller, including those rejected after close, until they return. */
/* Access-mode RX policy: 1500-byte payload, untagged Ethernet, no FCS. */
static __inline NDIS_STATUS KvpRxValidateAccessFrameLab(const UCHAR *frame, ULONG length)
{
    if (frame == NULL) return NDIS_STATUS_INVALID_DATA;
    if (length < 60 || length > 1514) return NDIS_STATUS_INVALID_LENGTH;
    if ((frame[12] == 0x81 && frame[13] == 0x00) ||
        (frame[12] == 0x88 && frame[13] == 0xa8)) return NDIS_STATUS_NOT_SUPPORTED;
    return NDIS_STATUS_SUCCESS;
}

#define KVP_RX_MAX_CONCURRENT 8u
typedef struct _KVP_RX_GATE {
    NDIS_SPIN_LOCK lock;
    ULONG active;
    int closed;
} KVP_RX_GATE;
VOID KvpRxGateInitialize(KVP_RX_GATE *gate);
/* Close is final; returns in-flight indications at its linearization point. */
ULONG KvpRxGateClose(KVP_RX_GATE *gate);
/* External quiescence of all entrants is mandatory before Destroy. */
VOID KvpRxGateDestroy(KVP_RX_GATE *gate);
NDIS_STATUS KvpRxIndicateBounded(KVP_RX_GATE *gate, NDIS_HANDLE adapter,
    NDIS_HANDLE nbl_pool, const UCHAR *frame, ULONG length);
/* Trusted nonpaged input. Caller must bound concurrency and quiesce before halt. */
NDIS_STATUS KvpRxIndicateCopy(NDIS_HANDLE adapter, NDIS_HANDLE nbl_pool,
                              const UCHAR *frame, ULONG length);
#endif
