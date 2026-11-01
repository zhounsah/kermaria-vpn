#ifndef KVP_RX_PIPELINE_STUB_NDIS_H
#define KVP_RX_PIPELINE_STUB_NDIS_H
#include "../ownership_lease_stubs/ndis.h"
#define TRUE 1
#define RtlCompareMemory(a,b,n) (memcmp((a),(b),(n)) == 0 ? (n) : 0)
#define UNREFERENCED_PARAMETER(x) ((void)(x))
#define InterlockedExchangePointer(p,v) __atomic_exchange_n((p),(v),__ATOMIC_SEQ_CST)
typedef void *PNDIS_MINIPORT_PAUSE_PARAMETERS;
VOID NdisMPauseComplete(NDIS_HANDLE handle);
#endif
