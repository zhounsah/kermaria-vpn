#ifndef KVP_LINK_SESSION_STUB_NDIS_H
#define KVP_LINK_SESSION_STUB_NDIS_H
#if defined(KVP_LINK_COMMIT_TEST_HOOK)
#define NdisReleaseSpinLock KvpTestBaseReleaseSpinLock
#endif
#include "../ownership_lease_stubs/ndis.h"
#ifndef InterlockedExchangePointer
#define InterlockedExchangePointer(p,v) __atomic_exchange_n((p),(v),__ATOMIC_SEQ_CST)
#endif
#if defined(KVP_LINK_COMMIT_TEST_HOOK)
#undef NdisReleaseSpinLock
void KvpTestLockReleased(NDIS_SPIN_LOCK *lock);
static inline void NdisReleaseSpinLock(NDIS_SPIN_LOCK *lock)
{ KvpTestBaseReleaseSpinLock(lock); KvpTestLockReleased(lock); }
#endif
typedef int64_t LONGLONG;
typedef struct { LONGLONG QuadPart; } LARGE_INTEGER;
typedef struct { unsigned char Type, Revision; unsigned short Size; } KVP_TIMER_HEADER;
typedef VOID NDIS_TIMER_FUNCTION(PVOID, PVOID, PVOID, PVOID);
typedef struct { KVP_TIMER_HEADER Header; ULONG AllocationTag; NDIS_TIMER_FUNCTION *TimerFunction; PVOID FunctionContext; } NDIS_TIMER_CHARACTERISTICS;
#define _Use_decl_annotations_
#define UNREFERENCED_PARAMETER(x) ((void)(x))
#define NDIS_OBJECT_TYPE_TIMER_CHARACTERISTICS 8
#define NDIS_TIMER_CHARACTERISTICS_REVISION_1 1
#define NDIS_SIZEOF_TIMER_CHARACTERISTICS_REVISION_1 sizeof(NDIS_TIMER_CHARACTERISTICS)
NDIS_STATUS NdisAllocateTimerObject(NDIS_HANDLE, NDIS_TIMER_CHARACTERISTICS *, NDIS_HANDLE *);
BOOLEAN NdisSetTimerObject(NDIS_HANDLE, LARGE_INTEGER, long, PVOID);
BOOLEAN NdisCancelTimerObject(NDIS_HANDLE);
void NdisFreeTimerObject(NDIS_HANDLE);
#endif
