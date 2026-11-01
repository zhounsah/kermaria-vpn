/* LAB_ONLY: active KVA owner must reject stale work after lease expiry.
 * pthread/NDIS doubles only; no worker or indication is connected. */
#include "kvp_session_state_lab.h"
#include "kvp_rx_retirement_lab.h"
#include "ndis_queue_lab.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
static ULONG64 fake_time=100;
int KeGetCurrentIrql(void) { return PASSIVE_LEVEL; }
ULONG64 KeQueryInterruptTimePrecise(ULONG64 *qpc) { *qpc=0; return fake_time; }
int main(int argc, char **argv)
{
    KVP_INSTANCE_REGISTRY_LAB registry;
    KVP_INSTANCE_ENTRY_LAB entry;
    KVP_FILE_BINDING_LAB binding;
    KVP_SESSION_STATE_LAB session;
    KVP_RX_RETIREMENT_LAB owner;
    KVP_RX_RETIREMENT_TICKET staged, staged_after, taken;
    KVP_RX_RETIREMENT_WORKER_TICKET worker, denied;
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
    assert(KvpRxRetirementStage(&owner,frame,sizeof(frame),&staged_after)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementWorkerAcquire(&owner,&worker)==NDIS_STATUS_SUCCESS);
    /* No new lease inspection is performed between admission and deadline.
     * Phase may still read ACTIVE; it is not proof of an unexpired lease. */
    assert(argc==2);
    if (strcmp(argv[1],"expire")==0) fake_time=deadline;
    else if (strcmp(argv[1],"regress")==0) fake_time=99;
    else if (strcmp(argv[1],"identity")==0) {
        NdisAcquireSpinLock(&registry.lock); entry.mac[5]=2; NdisReleaseSpinLock(&registry.lock);
    } else assert(0);
    assert(session.phase==KVP_SESSION_ACTIVE);
    assert(KvpRxRetirementWorkerAcquire(&owner,&denied)==NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpRxRetirementCommit(&owner,&staged,&worker)==NDIS_STATUS_NOT_ACCEPTED);
    size=99; assert(KvpRxRetirementTake(&owner,out,sizeof(out),&size,&worker,&taken)==NDIS_STATUS_NOT_ACCEPTED && size==0);
    assert(KvpRxRetirementCommit(&owner,&staged_after,&worker)==NDIS_STATUS_NOT_ACCEPTED);
    if (strcmp(argv[1],"identity")==0) {
        NdisAcquireSpinLock(&registry.lock); entry.mac[5]=1; NdisReleaseSpinLock(&registry.lock);
    }
    KvpRxRetirementSeal(&owner);
    assert(KvpRxRetirementWorkerRelease(&owner,&worker)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementPhase(&owner)==KVP_RX_RETIRE_DONE);
    KvpRxRetirementDestroy(&owner);
    assert(KvpFileBindingStop(&binding)==NDIS_STATUS_SUCCESS);
    assert(KvpSessionStateRevoke(&session)==NDIS_STATUS_SUCCESS);
    assert(KvpSessionStateDrainControlOnly(&session)==NDIS_STATUS_SUCCESS);
    KvpSessionStateDestroy(&session); KvpFileBindingDestroy(&binding);
    assert(KvpInstanceWithdrawAndDrain(&registry,&entry)==NDIS_STATUS_SUCCESS);
    KvpInstanceRegistryDestroy(&registry);
    printf("LAB_ONLY: owner KVA refuse stage et worker apres %s; aucun RX actif\n",argv[1]);
    return 0;
}
