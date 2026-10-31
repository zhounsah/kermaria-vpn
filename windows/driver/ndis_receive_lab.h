#ifndef KVP_NDIS_RECEIVE_LAB_H
#define KVP_NDIS_RECEIVE_LAB_H
#include "kvp_ndis.h"
/* Trusted nonpaged input. Caller must bound concurrency and quiesce before halt. */
NDIS_STATUS KvpRxIndicateCopy(NDIS_HANDLE adapter, NDIS_HANDLE nbl_pool,
                              const UCHAR *frame, ULONG length);
#endif
