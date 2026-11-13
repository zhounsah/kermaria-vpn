#ifndef KVP_LINK_OWNER_TEST_NDIS_H
#define KVP_LINK_OWNER_TEST_NDIS_H
#include <stdint.h>
#include <string.h>
#include <pthread.h>
typedef void VOID; typedef void *PVOID, *NDIS_HANDLE; typedef unsigned char BOOLEAN, UCHAR;
typedef uint64_t ULONG64; typedef int64_t LONGLONG; typedef int NDIS_STATUS;
typedef unsigned long ULONG;
typedef pthread_mutex_t NDIS_SPIN_LOCK;
typedef struct { LONGLONG QuadPart; } LARGE_INTEGER;
typedef struct { UCHAR Type, Revision; unsigned short Size; } NDIS_OBJECT_HEADER;
typedef VOID NDIS_TIMER_FUNCTION(PVOID, PVOID, PVOID, PVOID);
typedef struct { NDIS_OBJECT_HEADER Header; unsigned long AllocationTag; NDIS_TIMER_FUNCTION *TimerFunction; PVOID FunctionContext; } NDIS_TIMER_CHARACTERISTICS;
#define _Use_decl_annotations_
#define NDIS_OBJECT_TYPE_TIMER_CHARACTERISTICS 1
#define NDIS_TIMER_CHARACTERISTICS_REVISION_1 1
#define NDIS_SIZEOF_TIMER_CHARACTERISTICS_REVISION_1 sizeof(NDIS_TIMER_CHARACTERISTICS)
#define NDIS_STATUS_SUCCESS 0
#define NDIS_STATUS_INVALID_DATA 1
#define FALSE 0
#define PASSIVE_LEVEL 0
#define DISPATCH_LEVEL 2
#define UNREFERENCED_PARAMETER(x) ((void)(x))
#define NdisZeroMemory(p,n) memset((p),0,(n))
#define NdisMoveMemory(d,s,n) memmove((d),(s),(n))
static inline void NdisAllocateSpinLock(NDIS_SPIN_LOCK *p) { pthread_mutex_init(p,0); }
static inline void NdisFreeSpinLock(NDIS_SPIN_LOCK *p) { pthread_mutex_destroy(p); }
static inline void NdisAcquireSpinLock(NDIS_SPIN_LOCK *p) { pthread_mutex_lock(p); }
static inline void NdisReleaseSpinLock(NDIS_SPIN_LOCK *p) { pthread_mutex_unlock(p); }
int KeGetCurrentIrql(void);
ULONG64 KeQueryInterruptTimePrecise(ULONG64 *);
NDIS_STATUS NdisAllocateTimerObject(NDIS_HANDLE, NDIS_TIMER_CHARACTERISTICS *, NDIS_HANDLE *);
BOOLEAN NdisSetTimerObject(NDIS_HANDLE, LARGE_INTEGER, long, PVOID);
BOOLEAN NdisCancelTimerObject(NDIS_HANDLE);
void NdisFreeTimerObject(NDIS_HANDLE);
#endif
