/* Test-only combination: no Windows ABI, IRQL or scheduler claims. */
#ifndef KVP_DATA_OWNERSHIP_STUB_NDIS_H
#define KVP_DATA_OWNERSHIP_STUB_NDIS_H
#include "../stubs/ndis.h"
typedef unsigned char BOOLEAN;
typedef struct { pthread_mutex_t lock; pthread_cond_t zero; unsigned int users; int closing; } EX_RUNDOWN_REF;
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
