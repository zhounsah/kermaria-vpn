#ifndef KVP_NDIS_ATTRIBUTES_LAB_H
#define KVP_NDIS_ATTRIBUTES_LAB_H
#include "kvp_ndis.h"
/* Prototype only: caller must finish all required OIDs and lifecycle first. */
NDIS_STATUS KvpSetAdapterAttributes(NDIS_HANDLE handle, NDIS_HANDLE context, const UCHAR mac[6]);
#endif
