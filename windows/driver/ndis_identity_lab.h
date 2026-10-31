#ifndef KVP_NDIS_IDENTITY_LAB_H
#define KVP_NDIS_IDENTITY_LAB_H
#ifdef KVP_IDENTITY_TEST
#include "tests/identity_wdk_stub.h"
#else
#include "kvp_ndis.h"
#endif
/* LAB_ONLY. Caller serializes same-instance operations at PASSIVE_LEVEL.
 * reserve must atomically check all live instances and retain the reservation.
 * release is called only after a successful reserve followed by an error.
 * On success the caller owns the reservation until the adapter is fully halted. */
typedef NDIS_STATUS (*KVP_IDENTITY_RESERVE)(PVOID context, const UCHAR mac[6]);
typedef VOID (*KVP_IDENTITY_RELEASE)(PVOID context, const UCHAR mac[6]);
NDIS_STATUS KvpAcquirePersistentIdentity(NDIS_HANDLE adapter, PVOID context,
    KVP_IDENTITY_RESERVE reserve, KVP_IDENTITY_RELEASE release, UCHAR mac[6]);
#endif
