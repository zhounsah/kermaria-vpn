/* LAB_ONLY candidate resolver integration boundary. A successful session assertion or
 * caller-controlled field cannot bypass the unproven Pause/Halt lifetime. */
#include "ndis_data_candidate_lab.h"
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
#if !defined(KVP_LAB_DATA_CANDIDATE) || !KVP_LAB_DATA_CANDIDATE || !defined(KVP_LAB_CANDIDATE_ISOLATED) || !KVP_LAB_CANDIDATE_ISOLATED
#error Real data trial requires isolated candidate driver build.
#endif
#endif
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
BOOLEAN KvpAdapterCandidateResolve(KVP_INSTANCE_ENTRY_LAB *instance,
                                   KVP_ADAPTER_DATA_VIEW_LAB *view)
{
    if (view != NULL) NdisZeroMemory(view,sizeof(*view));
#if defined(KVP_LAB_REALDATA_TRIAL) && KVP_LAB_REALDATA_TRIAL
    return KvpDriverResolvePinnedAdapterTrialLab(instance, view);
#else
    (void)instance;
    return FALSE;
#endif
}
#endif
