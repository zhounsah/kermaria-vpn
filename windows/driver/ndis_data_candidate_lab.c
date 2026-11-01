/* LAB_ONLY hard-deny integration boundary. A successful session assertion or
 * caller-controlled field cannot bypass the unproven Pause/Halt lifetime. */
#include "ndis_data_candidate_lab.h"
#if defined(KVP_LAB_DATA_CANDIDATE) && KVP_LAB_DATA_CANDIDATE
BOOLEAN KvpAdapterCandidateResolve(KVP_INSTANCE_ENTRY_LAB *instance,
                                   KVP_ADAPTER_DATA_VIEW_LAB *view)
{
    (void)instance;
    if (view != NULL) NdisZeroMemory(view,sizeof(*view));
    return FALSE;
}
#endif
