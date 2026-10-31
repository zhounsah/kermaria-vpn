/* LAB_ONLY: composition expérimentale, jamais appelée par le miniport. */
#include "ndis_datapath_lab.h"

NDIS_STATUS KvpDatapathReceive(KVP_LIFECYCLE *lifecycle, KVP_OID_STATE *oid,
    NDIS_HANDLE adapter, NDIS_HANDLE nbl_pool, const UCHAR *current_mac,
    const UCHAR *frame, ULONG length, int *pause_ready)
{
    NDIS_STATUS status;
    if (pause_ready == NULL) return NDIS_STATUS_INVALID_DATA;
    *pause_ready = 0;
    if (lifecycle == NULL || oid == NULL || adapter == NULL || nbl_pool == NULL ||
        current_mac == NULL || frame == NULL) return NDIS_STATUS_INVALID_DATA;
    if (length < KVP_NDIS_FRAME_MIN || length > KVP_NDIS_FRAME_MAX)
        return NDIS_STATUS_INVALID_LENGTH;
    if (!KvpLifecycleAcquire(lifecycle)) return NDIS_STATUS_PAUSED;
    if (!KvpOidAcceptDestination(oid, frame, current_mac))
        status = NDIS_STATUS_NOT_ACCEPTED;
    else
        status = KvpRxIndicateCopy(adapter, nbl_pool, frame, length);
    *pause_ready = KvpLifecycleRelease(lifecycle);
    return status;
}
