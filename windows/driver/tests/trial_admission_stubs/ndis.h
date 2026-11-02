/* LAB_ONLY scheduling hook; no Windows lock, ABI or IRQL guarantee. */
#ifndef KVP_TRIAL_ADMISSION_STUB_NDIS_H
#define KVP_TRIAL_ADMISSION_STUB_NDIS_H
#define NdisReleaseSpinLock KvpTrialBaseReleaseSpinLock
#include "../link_session_stubs/ndis.h"
#undef NdisReleaseSpinLock
void KvpTrialAfterUnlock(NDIS_SPIN_LOCK *lock);
static inline void NdisReleaseSpinLock(NDIS_SPIN_LOCK *lock)
{
    KvpTrialBaseReleaseSpinLock(lock);
    KvpTrialAfterUnlock(lock);
}
#endif
