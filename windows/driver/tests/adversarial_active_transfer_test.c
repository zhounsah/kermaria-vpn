/* LAB_ONLY: demonstrate why the retirement transfer cannot hand off an
 * active session. Fake time and pthread NDIS stubs; no KVA1 dispatch, NDIS,
 * FILE_OBJECT, or real Halt is exercised. */
#include "kvp_session_state_lab.h"
#include "ndis_queue_lab.h"
#include <assert.h>
#include <stdio.h>
int KeGetCurrentIrql(void) { return 0; }
ULONG64 KeQueryInterruptTimePrecise(ULONG64 *qpc) { *qpc=0; return 100; }
int main(void)
{
    KVP_INSTANCE_REGISTRY_LAB registry; KVP_INSTANCE_ENTRY_LAB entry;
    KVP_FILE_BINDING_LAB file; KVP_SESSION_STATE_LAB state;
    UCHAR id[16]={1},mac[6]={2,0,0,0,0,1},org[16]={2},nonce[16]={3};
    ULONG64 deadline,incarnation; int adapter,new_owner,other;
    assert(KvpInstanceRegistryInitialize(&registry,10)==NDIS_STATUS_SUCCESS);
    KvpInstanceEntryInitialize(&entry);
    assert(KvpInstancePublishWithIdentity(&registry,&entry,42,&adapter,id,mac)==NDIS_STATUS_SUCCESS);
    assert(KvpDataCandidateResumeByInstance(&entry)==NDIS_STATUS_SUCCESS);
    KvpFileBindingInitialize(&file,&registry);
    assert(KvpFileBindingBind(&file,42,entry.generation)==NDIS_STATUS_SUCCESS);
    assert(KvpSessionStateInitialize(&state,&file)==NDIS_STATUS_SUCCESS);
    assert(KvpSessionStateActivate(&state,id,mac,42,entry.generation,org,nonce,10000000,&deadline)==NDIS_STATUS_SUCCESS);
    assert(entry.candidate_owner==&state && entry.candidate_session==NULL);
    assert(KvpInstanceTransferClaimForRetirement(&registry,42,entry.generation,&file,&new_owner,&incarnation)==NDIS_STATUS_SUCCESS);
    assert(entry.candidate_owner==NULL && entry.candidate_session==NULL);
    assert(KvpFileBindingAcquire(&file)==NULL);
    assert(KvpDataCandidatePublish(&state)==NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpInstanceClaim(&registry,42,entry.generation,&other)==NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpSessionStateRevoke(&state)==NDIS_STATUS_SUCCESS);
    assert(KvpSessionStateDrainControlOnly(&state)==NDIS_STATUS_SUCCESS);
    assert(KvpFileBindingClose(&file)==NDIS_STATUS_SUCCESS);
    KvpSessionStateDestroy(&state); KvpFileBindingDestroy(&file);
    KvpInstanceReleaseClaim(&registry,42,entry.generation,&new_owner);
    assert(KvpInstanceWithdrawAndDrain(&registry,&entry)==NDIS_STATUS_SUCCESS);
    KvpInstanceRegistryDestroy(&registry);
    puts("LAB_ONLY: ancien transfert de retraite inutilisable pour session active (association perdue)");
    return 0;
}
