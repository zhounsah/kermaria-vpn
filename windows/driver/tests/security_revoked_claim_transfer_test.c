/* LAB_ONLY: transfer vs terminal revocation under pthread/NDIS doubles.
 * No control endpoint, adapter or RX effect is connected. */
#include "kvp_session_state_lab.h"
#include "ndis_queue_lab.h"
#include <assert.h>
#include <stdio.h>
int KeGetCurrentIrql(void) { return PASSIVE_LEVEL; }
ULONG64 KeQueryInterruptTimePrecise(ULONG64 *qpc) { *qpc=0; return 100; }
int main(void)
{
    KVP_INSTANCE_REGISTRY_LAB registry;
    KVP_INSTANCE_ENTRY_LAB entry;
    KVP_FILE_BINDING_LAB binding;
    KVP_SESSION_STATE_LAB session;
    UCHAR id[16]={1},mac[6]={2,0,0,0,0,1},org[16]={2},nonce[16]={3};
    ULONG64 deadline=0, claim_generation=0;
    int adapter, detached_owner;
    assert(KvpInstanceRegistryInitialize(&registry,1)==NDIS_STATUS_SUCCESS);
    KvpInstanceEntryInitialize(&entry);
    assert(KvpInstancePublishWithIdentity(&registry,&entry,42,&adapter,id,mac)==NDIS_STATUS_SUCCESS);
    assert(KvpDataCandidateResumeByInstance(&entry)==NDIS_STATUS_SUCCESS);
    KvpFileBindingInitialize(&binding,&registry);
    assert(KvpFileBindingBind(&binding,42,entry.generation)==NDIS_STATUS_SUCCESS);
    assert(KvpSessionStateInitialize(&session,&binding)==NDIS_STATUS_SUCCESS);
    assert(KvpSessionStateActivate(&session,id,mac,42,entry.generation,org,nonce,KVP_LEASE_MIN_TICKS,&deadline)==NDIS_STATUS_SUCCESS);
    assert(KvpSessionStateRevoke(&session)==NDIS_STATUS_SUCCESS);
    /* A terminally revoked session must not transfer its claim to an owner. */
    assert(KvpFileBindingTransferActiveCandidate(&binding,&session,&detached_owner,&claim_generation)==NDIS_STATUS_NOT_ACCEPTED);
    assert(claim_generation==0 && entry.claimant==&binding);
    assert(KvpDataCandidatePublish(&session)==NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpFileBindingStop(&binding)==NDIS_STATUS_SUCCESS);
    assert(KvpSessionStateDrainControlOnly(&session)==NDIS_STATUS_SUCCESS);
    KvpSessionStateDestroy(&session);
    assert(KvpFileBindingReleaseClaim(&binding)==NDIS_STATUS_SUCCESS);
    KvpFileBindingDestroy(&binding);
    assert(KvpInstanceWithdrawAndDrain(&registry,&entry)==NDIS_STATUS_SUCCESS);
    KvpInstanceRegistryDestroy(&registry);
    puts("LAB_ONLY: transfert refuse un bail deja revoque; aucun effet RX actif");
    return 0;
}
