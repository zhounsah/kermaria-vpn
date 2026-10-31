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
typedef uint32_t NDIS_OID;
typedef pthread_mutex_t NDIS_SPIN_LOCK;
typedef struct _NET_BUFFER { ULONG length; UCHAR *data; struct _NET_BUFFER *next; } NET_BUFFER, *PNET_BUFFER;
typedef struct _NET_BUFFER_LIST { PNET_BUFFER first; struct _NET_BUFFER_LIST *next; NDIS_STATUS status; } NET_BUFFER_LIST, *PNET_BUFFER_LIST;
#define NDIS_STATUS_SUCCESS 0
#define NDIS_STATUS_INVALID_DATA 1
#define NDIS_STATUS_INVALID_LENGTH 2
#define NDIS_STATUS_RESOURCES 3
#define NDIS_STATUS_FAILURE 4
#define NDIS_STATUS_BUFFER_TOO_SHORT 5
#define NDIS_STATUS_NOT_SUPPORTED 6
#define NDIS_STATUS_PAUSED 7
#define OID_GEN_CURRENT_PACKET_FILTER 1
#define OID_GEN_CURRENT_LOOKAHEAD 2
#define OID_802_3_MULTICAST_LIST 3
#define OID_GEN_MAXIMUM_TOTAL_SIZE 4
#define OID_GEN_RECEIVE_BLOCK_SIZE 5
#define OID_GEN_TRANSMIT_BLOCK_SIZE 6
#define OID_GEN_RECEIVE_BUFFER_SPACE 7
#define OID_GEN_TRANSMIT_BUFFER_SPACE 8
#define OID_GEN_VENDOR_DESCRIPTION 9
#define OID_GEN_VENDOR_DRIVER_VERSION 10
#define OID_GEN_VENDOR_ID 11
#define NDIS_PACKET_TYPE_DIRECTED 1u
#define NDIS_PACKET_TYPE_MULTICAST 2u
#define NDIS_PACKET_TYPE_ALL_MULTICAST 4u
#define NDIS_PACKET_TYPE_BROADCAST 8u
#define NDIS_PACKET_TYPE_PROMISCUOUS 32u
#define POOL_FLAG_NON_PAGED 1
#define NET_BUFFER_DATA_LENGTH(x) ((x)->length)
#define NET_BUFFER_NEXT_NB(x) ((x)->next)
#define NET_BUFFER_LIST_FIRST_NB(x) ((x)->first)
#define NdisZeroMemory(p,n) memset((p),0,(n))
#define NdisMoveMemory(d,s,n) memmove((d),(s),(n))
#ifdef KVP_STUB_FAILURE_INJECTION
extern int kvp_test_alloc_fail_after;
#endif
static inline void *ExAllocatePool2(int flags, size_t n, int tag) {
    (void)flags; (void)tag;
#ifdef KVP_STUB_FAILURE_INJECTION
    if (kvp_test_alloc_fail_after == 0) return NULL;
    if (kvp_test_alloc_fail_after > 0) --kvp_test_alloc_fail_after;
#endif
    return malloc(n);
}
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
