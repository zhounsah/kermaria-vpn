/* Test stub only; does not implement or validate the WDK ABI or IRQL. */
#ifndef KVP_TEST_NDIS_H
#define KVP_TEST_NDIS_H
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
typedef void VOID;
typedef void *PVOID;
typedef unsigned char UCHAR;
typedef uint32_t ULONG;
typedef int NDIS_STATUS;
typedef pthread_mutex_t NDIS_SPIN_LOCK;
typedef struct { ULONG length; UCHAR *data; } NET_BUFFER, *PNET_BUFFER;
#define NDIS_STATUS_SUCCESS 0
#define NDIS_STATUS_INVALID_DATA 1
#define NDIS_STATUS_INVALID_LENGTH 2
#define NDIS_STATUS_RESOURCES 3
#define NDIS_STATUS_FAILURE 4
#define NDIS_STATUS_BUFFER_TOO_SHORT 5
#define POOL_FLAG_NON_PAGED 1
#define NET_BUFFER_DATA_LENGTH(x) ((x)->length)
#define NdisZeroMemory(p,n) memset((p),0,(n))
#define NdisMoveMemory(d,s,n) memmove((d),(s),(n))
static inline void *ExAllocatePool2(int flags, size_t n, int tag) { (void)flags; (void)tag; return malloc(n); }
static inline void ExFreePoolWithTag(void *p, int tag) { (void)tag; free(p); }
static inline void NdisAllocateSpinLock(NDIS_SPIN_LOCK *p) { (void)pthread_mutex_init(p, NULL); }
static inline void NdisFreeSpinLock(NDIS_SPIN_LOCK *p) { (void)pthread_mutex_destroy(p); }
static inline void NdisAcquireSpinLock(NDIS_SPIN_LOCK *p) { (void)pthread_mutex_lock(p); }
static inline void NdisReleaseSpinLock(NDIS_SPIN_LOCK *p) { (void)pthread_mutex_unlock(p); }
static inline void *NdisGetDataBuffer(PNET_BUFFER b, ULONG n, void *storage, ULONG align, ULONG offset) {
    (void)storage; (void)align; (void)offset;
    return n <= b->length ? b->data : NULL;
}
#endif
