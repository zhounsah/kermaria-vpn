/* LAB_ONLY: model the ACTIVE-to-Publish window with pthread/NDIS doubles.
 * Control-level admission is not exercised, and no RX effect is connected. */
#include "kvp_session_state_lab.h"
#include "ndis_queue_lab.h"
#include <assert.h>
#include <stdio.h>
static ULONG64 clock_ticks=100;
int KeGetCurrentIrql(void) { return PASSIVE_LEVEL; }
ULONG64 KeQueryInterruptTimePrecise(ULONG64 *qpc) { *qpc=0; return clock_ticks; }
int main(void)
{
    KVP_INSTANCE_REGISTRY_LAB registry;
    KVP_INSTANCE_ENTRY_LAB entry;
    KVP_FILE_BINDING_LAB binding;
    KVP_SESSION_STATE_LAB session;
    UCHAR id[16]={1},mac[6]={2,0,0,0,0,1},org[16]={2},nonce[16]={3};
    ULONG64 original=0, updated=0, discarded=0;
    int adapter;
    assert(KvpInstanceRegistryInitialize(&registry,1)==NDIS_STATUS_SUCCESS);
    KvpInstanceEntryInitialize(&entry);
    assert(KvpInstancePublishWithIdentity(&registry,&entry,42,&adapter,id,mac)==NDIS_STATUS_SUCCESS);
    assert(KvpDataCandidateResumeByInstance(&entry)==NDIS_STATUS_SUCCESS);
    KvpFileBindingInitialize(&binding,&registry);
    assert(KvpFileBindingBind(&binding,42,entry.generation)==NDIS_STATUS_SUCCESS);
    assert(KvpSessionStateInitialize(&session,&binding)==NDIS_STATUS_SUCCESS);
    assert(KvpSessionStateActivate(&session,id,mac,42,entry.generation,org,nonce,KVP_LEASE_MIN_TICKS,&original)==NDIS_STATUS_SUCCESS);
    assert(entry.candidate_session==NULL);
    ++clock_ticks;
    /* The session primitive does not represent IOCTL response visibility;
     * the control dispatch must serialize KVA1 and KVR1 independently. */
    assert(KvpSessionStateRenew(&session,nonce,original,KVP_LEASE_MIN_TICKS,&updated)==NDIS_STATUS_SUCCESS);
    assert(updated>original && KvpDataCandidatePublish(&session)==NDIS_STATUS_SUCCESS);
    ++clock_ticks;
    assert(KvpSessionStateRenew(&session,nonce,original,KVP_LEASE_MIN_TICKS,&discarded)==NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpSessionStateRevoke(&session)==NDIS_STATUS_SUCCESS);
    assert(KvpSessionStateDrainControlOnly(&session)==NDIS_STATUS_SUCCESS);
    KvpSessionStateDestroy(&session);
    assert(KvpFileBindingClose(&binding)==NDIS_STATUS_SUCCESS);
    KvpFileBindingDestroy(&binding);
    assert(KvpInstanceWithdrawAndDrain(&registry,&entry)==NDIS_STATUS_SUCCESS);
    KvpInstanceRegistryDestroy(&registry);
    puts("LAB_ONLY: renouvellement avant publication rend ancienne reponse obsolete dans modele; aucun IOCTL reel");
    return 0;
}
