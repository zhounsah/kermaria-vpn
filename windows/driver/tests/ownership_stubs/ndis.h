/* User-mode model only. This does not model the WDK ABI or IRQL. */
#ifndef KVP_OWNERSHIP_STUB_NDIS_H
#define KVP_OWNERSHIP_STUB_NDIS_H
#include <pthread.h>
#include <stdint.h>
#include <string.h>
typedef void VOID;
typedef void *PVOID;
typedef unsigned char BOOLEAN;
typedef unsigned char UCHAR;
typedef uint32_t ULONG;
typedef uint64_t ULONG64;
typedef int NDIS_STATUS;
typedef pthread_mutex_t NDIS_SPIN_LOCK;
typedef struct { pthread_mutex_t lock; pthread_cond_t zero; unsigned int users; int closing; } EX_RUNDOWN_REF;
#define NDIS_STATUS_SUCCESS 0
#define NDIS_STATUS_INVALID_DATA 1
#define NDIS_STATUS_NOT_ACCEPTED 2
#define FALSE 0
#define TRUE 1
#define NdisZeroMemory(p,n) memset((p),0,(n))
static inline void NdisAllocateSpinLock(NDIS_SPIN_LOCK *p) { pthread_mutex_init(p, 0); }
static inline void NdisFreeSpinLock(NDIS_SPIN_LOCK *p) { pthread_mutex_destroy(p); }
static inline void NdisAcquireSpinLock(NDIS_SPIN_LOCK *p) { pthread_mutex_lock(p); }
static inline void NdisReleaseSpinLock(NDIS_SPIN_LOCK *p) { pthread_mutex_unlock(p); }
static inline void ExInitializeRundownProtection(EX_RUNDOWN_REF *p) {
    pthread_mutex_init(&p->lock, 0); pthread_cond_init(&p->zero, 0); p->users=0; p->closing=0;
}
static inline int ExAcquireRundownProtection(EX_RUNDOWN_REF *p) {
    int ok; pthread_mutex_lock(&p->lock); ok=!p->closing; if (ok) ++p->users; pthread_mutex_unlock(&p->lock); return ok;
}
static inline void ExReleaseRundownProtection(EX_RUNDOWN_REF *p) {
    pthread_mutex_lock(&p->lock); if (--p->users == 0) pthread_cond_broadcast(&p->zero); pthread_mutex_unlock(&p->lock);
}
static inline void ExWaitForRundownProtectionRelease(EX_RUNDOWN_REF *p) {
    pthread_mutex_lock(&p->lock); p->closing=1; while (p->users) pthread_cond_wait(&p->zero,&p->lock); pthread_mutex_unlock(&p->lock);
}
#endif
