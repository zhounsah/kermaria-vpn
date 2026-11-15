/* LAB_ONLY: owner/claim/queue with pthread NDIS doubles. Staged tickets must
 * keep their retirement owner and claim alive until acknowledged. */
#include "kvp_rx_retirement_lab.h"
#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include "kvp_session_lease_lab.h"
/* Ownership-only fixture: no live data admission is exercised here. */
BOOLEAN KvpSessionLeaseCurrentForData(KVP_SESSION_LEASE_LAB *lease,
                                      const KVP_INSTANCE_ENTRY_LAB *entry)
{ (void)lease; (void)entry; return 0; }
#ifdef KVP_TEST_OLD_COMMIT_API
#define TEST_TAKE(o,d,c,l,w,e) KvpRxRetirementTake((o),(d),(c),(l),(e))
#define TEST_COMMIT(owner,ticket,worker) KvpRxRetirementCommit((owner),(ticket))
#else
#define TEST_TAKE(o,d,c,l,w,e) KvpRxRetirementTake((o),(d),(c),(l),(w),(e))
#define TEST_COMMIT(owner,ticket,worker) KvpRxRetirementCommit((owner),(ticket),(worker))
#endif
static KVP_RX_RETIREMENT_LAB owner;
static void *seal_worker(void *unused) { (void)unused; KvpRxRetirementSeal(&owner); return NULL; }
int main(void)
{
    KVP_INSTANCE_REGISTRY_LAB registry; KVP_INSTANCE_ENTRY_LAB entry;
    KVP_RX_RETIREMENT_TICKET first,second,fresh,active; UCHAR id[16]={1},mac[6]={2,0,0,0,0,1},frame[60],out[60];
#ifndef KVP_TEST_OLD_COMMIT_API
    KVP_RX_RETIREMENT_WORKER_TICKET worker;
#endif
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
    assert(TEST_COMMIT(&owner,&second,NULL)==NDIS_STATUS_NOT_ACCEPTED);
    assert(KvpRxRetirementPhase(&owner)==KVP_RX_RETIRE_DONE);
    assert(TEST_COMMIT(&owner,&second,NULL)!=NDIS_STATUS_SUCCESS);
    assert(KvpInstanceClaim(&registry,42,entry.generation,&new_file)==NDIS_STATUS_SUCCESS);
    KvpRxRetirementDestroy(&owner);
    assert(KvpRxRetirementInitialize(&owner,&registry,42,entry.generation,&new_file)==NDIS_STATUS_SUCCESS);
    assert(KvpRxRetirementStage(&owner,frame,sizeof(frame),&fresh)==NDIS_STATUS_SUCCESS);
#ifndef KVP_TEST_OLD_COMMIT_API
    assert(KvpRxRetirementWorkerAcquire(&owner,&worker)==NDIS_STATUS_SUCCESS);
#endif
    assert(TEST_COMMIT(&owner,&first,&worker)!=NDIS_STATUS_SUCCESS);
    assert(TEST_COMMIT(&owner,&fresh,&worker)==NDIS_STATUS_SUCCESS);
    assert(TEST_TAKE(&owner,out,sizeof(out),&length,&worker,&active)==NDIS_STATUS_SUCCESS && length==60);
    assert(KvpRxRetirementRelease(&owner,&active)==NDIS_STATUS_SUCCESS);
#ifndef KVP_TEST_OLD_COMMIT_API
    assert(KvpRxRetirementWorkerRelease(&owner,&worker)==NDIS_STATUS_SUCCESS);
#endif
    KvpRxRetirementSeal(&owner); assert(KvpRxRetirementPhase(&owner)==KVP_RX_RETIRE_DONE);
    KvpRxRetirementDestroy(&owner);
    assert(KvpInstanceWithdrawAndDrain(&registry,&entry)==NDIS_STATUS_SUCCESS);
    KvpInstanceRegistryDestroy(&registry);
    puts("LAB_ONLY: stages scelles retiennent claim jusqu'aux acknowledgements uniques"); return 0;
}
