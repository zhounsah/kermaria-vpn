#ifndef KVP_ADVERSARIAL_SESSION_KERNEL_NDIS_H
#define KVP_ADVERSARIAL_SESSION_KERNEL_NDIS_H
#include "../ownership_lease_stubs/ndis.h"
/* Test scheduling hook before the pthread lock: not part of the driver. */
void KvpAdversarialSessionBeforeLock(NDIS_SPIN_LOCK *lock);
static inline void KvpAdversarialAcquire(NDIS_SPIN_LOCK *lock)
{
    KvpAdversarialSessionBeforeLock(lock);
    NdisAcquireSpinLock(lock);
}
#define NdisAcquireSpinLock(lock) KvpAdversarialAcquire(lock)
#endif
