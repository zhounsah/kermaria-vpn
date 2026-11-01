/* LAB_ONLY: owner/claim/queue with pthread NDIS doubles. Staged tickets must
 * keep their retirement owner and claim alive until acknowledged. */
#include "kvp_rx_retirement_lab.h"
#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
static KVP_RX_RETIREMENT_LAB owner;
static void *seal_worker(void *unused) { (void)unused; KvpRxRetirementSeal(&owner); return NULL; }
int main(void)
{
    KVP_INSTANCE_REGISTRY_LAB registry; KVP_INSTANCE_ENTRY_LAB entry;
    KVP_RX_RETIREMENT_TICKET first,second,fresh,active; UCHAR id[16]={1},mac[6]={2,0,0,0,0,1},frame[60],out[60];
    ULONG length; int adapter,old_file,new_file,phase; NDIS_STATUS claim,ack; pthread_t thread;
    memset(frame,0x42,sizeof(frame));
    assert(KvpInstanceRegistryInitialize(&registry,10)==NDIS_STATUS_SUCCESS);
    KvpInstanceEntryInitialize(&entry);
    assert(KvpInstancePublishWithIdentity(&registry,&entry,42,&adapter,id,mac)==NDIS_STATUS_SUCCESS);
    entry.candidate_paused=0; /* fake Restart */
    assert(KvpInstanceClaim(&registry,42,entry.generation,&old_file)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementInitialize(&owner,&registry,42,entry.generation,&old_file)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementStage(&owner,frame,sizeof(frame),&first)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementStage(&owner,frame,sizeof(frame),&second)==NDIS_STATUS_SUCCESS);
    /* Both callers retain unacknowledged tickets; Seal wins before either
     * Commit or Discard. This is a deterministic interleaving, no NDIS. */
    assert(pthread_create(&thread,NULL,seal_worker,NULL)==0 && pthread_join(thread,NULL)==0);
    phase=KvpRxRetirementPhase(&owner);
    claim=KvpInstanceClaim(&registry,42,entry.generation,&new_file);
    if(phase==KVP_RX_RETIRE_DONE && claim==NDIS_STATUS_SUCCESS) {
        KvpInstanceReleaseClaim(&registry,42,entry.generation,&new_file);
        KvpRxRetirementDestroy(&owner);
        assert(KvpInstanceWithdrawAndDrain(&registry,&entry)==NDIS_STATUS_SUCCESS);
        KvpInstanceRegistryDestroy(&registry);
        puts("LAB_ONLY: ECHEC stages non acquittes, owner DONE et nouvelle claim accordee"); return 2;
    }
    assert(phase==KVP_RX_RETIRE_SEALED && claim==NDIS_STATUS_NOT_ACCEPTED);
    ack=KvpRxRetirementDiscard(&owner,&first);
    assert(ack==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementPhase(&owner)==KVP_RX_RETIRE_SEALED);
    assert(KvpRxRetirementDiscard(&owner,&first)!=NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementPhase(&owner)==KVP_RX_RETIRE_SEALED);
    assert(KvpInstanceClaim(&registry,42,entry.generation,&new_file)==NDIS_STATUS_NOT_ACCEPTED);
    /* Commit after Seal refuses delivery but must acknowledge exactly once. */
    assert(KvpRxRetirementCommit(&owner,&second)==NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpRxRetirementPhase(&owner)==KVP_RX_RETIRE_DONE);
    assert(KvpRxRetirementCommit(&owner,&second)!=NDIS_STATUS_SUCCESS);
    assert(KvpInstanceClaim(&registry,42,entry.generation,&new_file)==NDIS_STATUS_SUCCESS);
    KvpRxRetirementDestroy(&owner);
    assert(KvpRxRetirementInitialize(&owner,&registry,42,entry.generation,&new_file)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementStage(&owner,frame,sizeof(frame),&fresh)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementCommit(&owner,&first)!=NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementCommit(&owner,&fresh)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementTake(&owner,out,sizeof(out),&length,&active)==NDIS_STATUS_SUCCESS && length==60);
    assert(KvpRxRetirementRelease(&owner,&active)==NDIS_STATUS_SUCCESS);
    KvpRxRetirementSeal(&owner); assert(KvpRxRetirementPhase(&owner)==KVP_RX_RETIRE_DONE);
    KvpRxRetirementDestroy(&owner);
    assert(KvpInstanceWithdrawAndDrain(&registry,&entry)==NDIS_STATUS_SUCCESS);
    KvpInstanceRegistryDestroy(&registry);
    puts("LAB_ONLY: stages scelles retiennent claim jusqu'aux acknowledgements uniques"); return 0;
}
