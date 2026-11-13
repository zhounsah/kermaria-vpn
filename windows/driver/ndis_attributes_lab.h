#ifndef KVP_NDIS_ATTRIBUTES_LAB_H
#define KVP_NDIS_ATTRIBUTES_LAB_H
#include "kvp_ndis.h"
/* No default address: require a nonzero unicast MAC; U/L bit is user-selectable. */
int KvpIsValidLabMac(const UCHAR *mac, UINT length);
/* Prototype only: lifecycle, OIDs and runtime still need validation. */
NDIS_STATUS KvpSetAdapterAttributes(NDIS_HANDLE handle, NDIS_HANDLE context, const UCHAR mac[6]);
#endif
