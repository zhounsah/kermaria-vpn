/* LAB_ONLY: hypothetical detached RX after Pause/Restart, under pthread
 * and NDIS doubles. No real NDIS work item or data indication is connected. */
#include "kvp_session_state_lab.h"
#include "kvp_rx_retirement_lab.h"
#include "ndis_queue_lab.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
int KeGetCurrentIrql(void) { return PASSIVE_LEVEL; }
ULONG64 KeQueryInterruptTimePrecise(ULONG64 *qpc) { *qpc=0; return 100; }
int main(void)
{
    KVP_INSTANCE_REGISTRY_LAB registry;
    KVP_INSTANCE_ENTRY_LAB entry;
    KVP_FILE_BINDING_LAB binding;
    KVP_SESSION_STATE_LAB session;
    KVP_SESSION_SNAPSHOT_LAB snapshot;
    KVP_RX_RETIREMENT_LAB owner;
    KVP_RX_RETIREMENT_TICKET staged, taken;
    KVP_RX_RETIREMENT_WORKER_TICKET worker;
    UCHAR id[16]={1}, mac[6]={2,0,0,0,0,1}, org[16]={2}, nonce[16]={3};
    UCHAR frame[60]={0x42}, out[60]; ULONG size=0;
    ULONG64 deadline=0, claim_generation=0; int adapter;
    assert(KvpInstanceRegistryInitialize(&registry,1)==NDIS_STATUS_SUCCESS);
    KvpInstanceEntryInitialize(&entry);
    assert(KvpInstancePublishWithIdentity(&registry,&entry,42,&adapter,id,mac)==NDIS_STATUS_SUCCESS);
    assert(KvpDataCandidateResumeByInstance(&entry)==NDIS_STATUS_SUCCESS);
    KvpFileBindingInitialize(&binding,&registry);
    assert(KvpFileBindingBind(&binding,42,entry.generation)==NDIS_STATUS_SUCCESS);
    assert(KvpSessionStateInitialize(&session,&binding)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementPrepareActive(&owner)==NDIS_STATUS_SUCCESS);
    assert(KvpSessionStateActivate(&session,id,mac,42,entry.generation,org,nonce,KVP_LEASE_MIN_TICKS,&deadline)==NDIS_STATUS_SUCCESS);
    assert(KvpFileBindingTransferActiveCandidate(&binding,&session,&owner,&claim_generation)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementAdoptTransferred(&owner,&registry,42,entry.generation,claim_generation)==NDIS_STATUS_SUCCESS);
    assert(KvpDataCandidatePublish(&session)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementStage(&owner,frame,sizeof(frame),&staged)==NDIS_STATUS_SUCCESS);
    KvpDataCandidateStopByInstance(&entry);
    assert(KvpSessionLeaseInspect(&session.lease,&snapshot)==NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpDataCandidateResumeByInstance(&entry)==NDIS_STATUS_SUCCESS);
    /* The detached owner is not sealed by Stop. Merely checking the same
     * claim incarnation cannot detect that Pause revoked this session. */
    assert(KvpRxRetirementWorkerAcquire(&owner,&worker)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementCommit(&owner,&staged,&worker)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementTake(&owner,out,sizeof(out),&size,&worker,&taken)==NDIS_STATUS_SUCCESS);
    assert(size==sizeof(frame) && memcmp(frame,out,size)==0);
    assert(KvpRxRetirementRelease(&owner,&taken)==NDIS_STATUS_SUCCESS);
    KvpRxRetirementSeal(&owner);
    assert(KvpRxRetirementWorkerRelease(&owner,&worker)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementPhase(&owner)==KVP_RX_RETIRE_DONE);
    KvpRxRetirementDestroy(&owner);
    assert(KvpFileBindingStop(&binding)==NDIS_STATUS_SUCCESS);
    assert(KvpSessionStateDrainControlOnly(&session)==NDIS_STATUS_SUCCESS);
    KvpSessionStateDestroy(&session); KvpFileBindingDestroy(&binding);
    assert(KvpInstanceWithdrawAndDrain(&registry,&entry)==NDIS_STATUS_SUCCESS);
    KvpInstanceRegistryDestroy(&registry);
    puts("LAB_ONLY: stage avant Pause encore retirable apres Restart dans modele isole; aucun RX actif");
    return 0;
}
